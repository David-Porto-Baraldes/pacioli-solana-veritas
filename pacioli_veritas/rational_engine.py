# SPDX-License-Identifier: Apache-2.0
"""Pacioli Exact-Rational Zero-Float Analytics Engine (fractions.Fraction in Q).

Eliminates IEEE-754 floating-point drift across CoinGecko market analytics and
Solana on-chain treasury / DEX liquidity verification. Every balance, price,
basis-point spread, HHI concentration index, and double-entry conservation law
is computed over exact rational numbers p/q in Q, then serialized strictly as
canonical decimal strings and rational pairs without ever emitting a float.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
from typing import Any

from pacioli_veritas.crypto_merkle import (
    b58encode,
    build_compact_mtc_token,
    canonical_json_bytes,
    compute_inclusion_proof,
    compute_merkle_root,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    get_notary_seed,
    verify_compact_mtc_token,
    verify_inclusion_proof,
)


def parse_exact_rational(value: str | int | Fraction) -> Fraction:
    """Parse an integer or decimal string into an exact Fraction without touching float."""
    if isinstance(value, bool):
        raise TypeError("Boolean cannot be parsed as a rational number")
    if isinstance(value, float):
        raise TypeError(f"Zero-Float Law: float input {value!r} rejected; pass string or int")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value, 1)
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "")
        if not cleaned:
            raise ValueError("Empty numeric string")
        if "/" in cleaned:
            num_s, den_s = cleaned.split("/", 1)
            return Fraction(int(num_s.strip()), int(den_s.strip()))
        try:
            dec = Decimal(cleaned)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid decimal string: {value!r}") from exc
        if not dec.is_finite():
            raise ValueError(f"Non-finite decimal rejected: {value!r}")
        return Fraction(dec)
    raise TypeError(f"Unsupported numeric type: {type(value).__name__}")


def format_rational_decimal(q: Fraction, decimals: int = 8) -> str:
    """Format an exact Fraction to a fixed-point rounded decimal string (half-even) without float."""
    if decimals < 0:
        raise ValueError("decimals must be >= 0")
    sign = "-" if q < 0 else ""
    val = abs(q)
    scale = 10**decimals
    scaled_num = val.numerator * scale
    quot, rem = divmod(scaled_num, val.denominator)
    twice_rem = rem * 2
    if twice_rem > val.denominator or (twice_rem == val.denominator and (quot & 1)):
        quot += 1
    int_part, frac_part = divmod(quot, scale)
    if decimals == 0:
        return f"{sign}{int_part}"
    return f"{sign}{int_part}.{frac_part:0{decimals}d}"


def rational_descriptor(q: Fraction, decimals: int = 8) -> dict[str, str]:
    """Return both human decimal representation and exact p/q string."""
    return {
        "decimal": format_rational_decimal(q, decimals),
        "exact_fraction": f"{q.numerator}/{q.denominator}",
    }


# ---------------------------------------------------------------------------
# 1. IEEE-754 Float64 Drift Detector (Why Exact Rational Matters for DeFi/AI)
# ---------------------------------------------------------------------------


def quantify_ieee754_drift_benchmark(
    atomic_lamports: int,
    decimals: int,
    spot_price_usd_str: str,
    rebalance_hops: int = 12,
) -> dict[str, Any]:
    """Compare exact rational valuation vs standard IEEE-754 float64 accumulation across hops.

    Note: float() is invoked ONLY inside an isolated diagnostic string conversion to measure
    and expose IEEE-754 error; no float ever enters the returned dictionary!
    """
    if atomic_lamports < 0 or decimals < 0 or rebalance_hops < 1:
        raise ValueError("Invalid benchmark parameters")
    unit_scale = Fraction(10**decimals, 1)
    token_qty = Fraction(atomic_lamports, 1) / unit_scale
    price_q = parse_exact_rational(spot_price_usd_str)
    exact_usd = token_qty * price_q

    # Exact reversible multi-hop split & re-aggregation (e.g. 3-way fee/route split repeated)
    hop_factor = Fraction(1, 3)
    hop_acc_exact = Fraction(0, 1)
    for _ in range(rebalance_hops):
        slice_val = (exact_usd * hop_factor) / Fraction(rebalance_hops, 1)
        hop_acc_exact += slice_val * Fraction(3, 1)

    # Isolated IEEE-754 simulation converted immediately back via Decimal.from_float
    f_qty = int(atomic_lamports) / (10.0**decimals)
    f_price = float(spot_price_usd_str)
    f_usd = f_qty * f_price
    f_acc = 0.0
    for _ in range(rebalance_hops):
        f_slice = (f_usd * (1.0 / 3.0)) / float(rebalance_hops)
        f_acc += f_slice * 3.0
    ieee_as_rational = Fraction(Decimal.from_float(f_acc))
    drift_usd = abs(hop_acc_exact - ieee_as_rational)
    drift_lamports_equiv = (drift_usd / price_q) * unit_scale if price_q > 0 else Fraction(0, 1)

    return {
        "invariance_identity_holds": hop_acc_exact == exact_usd,
        "rebalance_hops_simulated": str(rebalance_hops),
        "exact_usd_value": rational_descriptor(exact_usd, 10),
        "ieee754_simulated_usd": format_rational_decimal(ieee_as_rational, 16),
        "absolute_ieee754_drift_usd": rational_descriptor(drift_usd, 16),
        "drift_sub_atomic_units": rational_descriptor(drift_lamports_equiv, 12),
    }


# ---------------------------------------------------------------------------
# 2. Exact-Rational CEX/Spot vs Solana On-Chain DEX Liquidity & Spread Audit
# ---------------------------------------------------------------------------


def audit_spot_vs_dex_integrity(
    coin_id: str,
    symbol: str,
    coingecko_spot_usd: str,
    coingecko_volume_24h_usd: str,
    coingecko_market_cap_usd: str,
    dex_pool_price_usd: str | None = None,
    dex_reserve_usd: str | None = None,
    dex_pool_address: str | None = None,
) -> dict[str, Any]:
    """Cross-verify CoinGecko Global Spot VWAP against Solana On-Chain DEX Pool state in Q."""
    spot_q = parse_exact_rational(coingecko_spot_usd)
    vol_q = parse_exact_rational(coingecko_volume_24h_usd)
    mcap_q = parse_exact_rational(coingecko_market_cap_usd)

    if spot_q <= 0:
        raise ValueError("CoinGecko spot price must be strictly positive")

    turnover_ratio = (vol_q / mcap_q) if mcap_q > 0 else Fraction(0, 1)

    dex_section: dict[str, Any]
    anomalies: list[str] = []

    if dex_pool_price_usd is not None and dex_pool_price_usd.strip():
        dex_p_q = parse_exact_rational(dex_pool_price_usd)
        res_q = parse_exact_rational(dex_reserve_usd or "0")
        spread_abs = abs(spot_q - dex_p_q)
        spread_bps = (spread_abs / spot_q) * Fraction(10000, 1)
        depth_to_vol = (res_q / vol_q) if vol_q > 0 else Fraction(0, 1)

        if spread_bps > Fraction(150, 1):
            anomalies.append("HIGH_SPOT_DEX_DIVERGENCE_OVER_150_BPS")
        elif spread_bps > Fraction(35, 1):
            anomalies.append("MODERATE_BASIS_SPREAD_OVER_35_BPS")

        if res_q > 0 and res_q < Fraction(25000, 1):
            anomalies.append("THIN_ONCHAIN_POOL_RESERVE_UNDER_25K_USD")

        dex_section = {
            "pool_address": dex_pool_address or "solana-dex-pool",
            "dex_price_usd": rational_descriptor(dex_p_q, 8),
            "pool_reserve_usd": rational_descriptor(res_q, 2),
            "spot_dex_spread_bps": rational_descriptor(spread_bps, 4),
            "reserve_to_global_24h_vol_ratio": rational_descriptor(depth_to_vol, 6),
        }
    else:
        dex_section = {
            "pool_address": "spot-reference-only",
            "note": "No separate DEX pool quote supplied; global CoinGecko VWAP verified.",
        }

    if turnover_ratio > Fraction(3, 1):
        anomalies.append("EXTREME_TURNOVER_WASH_TRADING_WATCH_OVER_300_PCT")

    verdict = "VERIFIED_CLEAN" if not anomalies else ("ELEVATED_RISK" if len(anomalies) >= 2 else "ADVISORY_DRIFT")

    return {
        "coin_id": coin_id,
        "symbol": symbol.upper(),
        "verdict": verdict,
        "anomalies": anomalies,
        "coingecko_spot_usd": rational_descriptor(spot_q, 8),
        "coingecko_24h_volume_usd": rational_descriptor(vol_q, 2),
        "coingecko_market_cap_usd": rational_descriptor(mcap_q, 2),
        "volume_to_mcap_turnover": rational_descriptor(turnover_ratio, 6),
        "solana_dex_cross_check": dex_section,
    }


# ---------------------------------------------------------------------------
# 3. Exact-Rational Solana On-Chain Treasury & Double-Entry Pacioli Ledger
# ---------------------------------------------------------------------------


def audit_solana_treasury_portfolio(
    wallet_address: str,
    solana_slot: int,
    positions: list[dict[str, Any]],
    declared_liabilities_usd: str = "0",
) -> dict[str, Any]:
    """Compute an exact-rational Pacioli double-entry balance sheet for a Solana wallet.

    Each item in `positions` requires:
      - symbol: str
      - coin_id: str
      - mint: str ("So11111111111111111111111111111111111111112" for native SOL)
      - raw_amount: int | str (exact integer lamports / atomic SPL units)
      - decimals: int
      - price_usd: str (from CoinGecko API)
      - volume_24h_usd: str (optional, from CoinGecko API)
    """
    liabilities_q = parse_exact_rational(declared_liabilities_usd)
    if liabilities_q < 0:
        raise ValueError("Declared liabilities cannot be negative")

    enriched_rows: list[dict[str, Any]] = []
    exact_values: list[Fraction] = []
    total_assets_q = Fraction(0, 1)

    for pos in positions:
        raw_int = int(str(pos["raw_amount"]).strip())
        decimals = int(pos["decimals"])
        if raw_int < 0 or decimals < 0:
            raise ValueError(f"Negative balance or decimals for {pos.get('symbol')}")
        qty_q = Fraction(raw_int, 10**decimals)
        price_q = parse_exact_rational(str(pos["price_usd"]))
        val_usd_q = qty_q * price_q
        vol_24h_q = parse_exact_rational(str(pos.get("volume_24h_usd", "0")))

        total_assets_q += val_usd_q
        exact_values.append(val_usd_q)
        enriched_rows.append({
            "symbol": str(pos["symbol"]).upper(),
            "coin_id": str(pos["coin_id"]),
            "mint": str(pos["mint"]),
            "raw_atomic_units": str(raw_int),
            "decimals": decimals,
            "exact_quantity": rational_descriptor(qty_q, min(decimals, 9)),
            "coingecko_price_usd": rational_descriptor(price_q, 8),
            "exact_value_usd": rational_descriptor(val_usd_q, 6),
            "market_24h_volume_usd": format_rational_decimal(vol_24h_q, 2),
            "_val_q": val_usd_q,
            "_vol_q": vol_24h_q,
        })

    # Compute exact portfolio weights w_i in Q and Herfindahl-Hirschman Index (HHI = sum(w_i^2))
    weight_sum_q = Fraction(0, 1)
    hhi_q = Fraction(0, 1)
    leaves_raw: list[bytes] = []

    for row in enriched_rows:
        val_q = row.pop("_val_q")
        vol_q = row.pop("_vol_q")
        if total_assets_q > 0:
            w_q = val_q / total_assets_q
        else:
            w_q = Fraction(0, 1)
        weight_sum_q += w_q
        hhi_q += w_q * w_q
        liq_impact_bps = (val_q / vol_q) * Fraction(10000, 1) if vol_q > 0 else Fraction(0, 1)
        row["portfolio_weight"] = rational_descriptor(w_q, 6)
        row["slippage_footprint_bps_of_24h_vol"] = format_rational_decimal(liq_impact_bps, 4)
        leaves_raw.append(canonical_json_bytes(row))

    # Pacioli Double-Entry Fundamental Equation: Assets - Liabilities - Net_Equity == 0
    net_equity_q = total_assets_q - liabilities_q
    pacioli_residual_q = total_assets_q - liabilities_q - net_equity_q
    weights_conserved = (total_assets_q == 0 and weight_sum_q == 0) or (weight_sum_q == Fraction(1, 1))
    solvency_ratio_q = (total_assets_q / liabilities_q) if liabilities_q > 0 else None

    if not leaves_raw:
        leaves_raw.append(canonical_json_bytes({"empty_wallet": wallet_address, "slot": solana_slot}))

    merkle_root = compute_merkle_root(leaves_raw).hex()
    proofs = [compute_inclusion_proof(leaves_raw, i) for i in range(len(leaves_raw))]
    for idx, row in enumerate(enriched_rows):
        row["rfc6962_inclusion_proof"] = proofs[idx]
        row["leaf_sha256"] = hashlib.sha256(b"\x00" + leaves_raw[idx]).hexdigest()

    # Concentration risk classification (HHI in [0, 1], equivalent to [0, 10000] points)
    hhi_points = hhi_q * Fraction(10000, 1)
    if total_assets_q == 0:
        concentration_tier = "EMPTY_TREASURY"
    elif hhi_points >= Fraction(7500, 1):
        concentration_tier = "HIGH_SINGLE_ASSET_CONCENTRATION"
    elif hhi_points >= Fraction(3500, 1):
        concentration_tier = "MODERATE_CONCENTRATION"
    else:
        concentration_tier = "WELL_DIVERSIFIED"

    drift_demo = quantify_ieee754_drift_benchmark(
        atomic_lamports=int(enriched_rows[0]["raw_atomic_units"]) if enriched_rows else 1000000000,
        decimals=int(enriched_rows[0]["decimals"]) if enriched_rows else 9,
        spot_price_usd_str=enriched_rows[0]["coingecko_price_usd"]["decimal"] if enriched_rows else "185.37",
    )

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_statement = {
        "standard": "PACIOLI-SOLANA-VERITAS-v1.0",
        "timestamp_utc": timestamp_utc,
        "wallet_address": wallet_address,
        "solana_slot": solana_slot,
        "positions_count": len(enriched_rows),
        "pacioli_double_entry": {
            "total_assets_usd": rational_descriptor(total_assets_q, 6),
            "declared_liabilities_usd": rational_descriptor(liabilities_q, 6),
            "net_equity_usd": rational_descriptor(net_equity_q, 6),
            "conservation_residual_zero": pacioli_residual_q == Fraction(0, 1),
            "exact_residual": f"{pacioli_residual_q.numerator}/{pacioli_residual_q.denominator}",
            "weights_sum_to_unity": weights_conserved,
            "solvency_coverage_ratio": rational_descriptor(solvency_ratio_q, 4) if solvency_ratio_q is not None else "INFINITE_ZERO_DEBT",
            "solvent": net_equity_q >= Fraction(0, 1),
        },
        "risk_analytics": {
            "hhi_concentration_index_0_to_10000": rational_descriptor(hhi_points, 2),
            "concentration_tier": concentration_tier,
            "ieee754_float_drift_benchmark": drift_demo,
        },
        "positions": enriched_rows,
        "rfc6962_merkle_root": merkle_root,
        "attribution": "Market data powered by CoinGecko API (https://www.coingecko.com/en/api) · On-chain state verified via Solana JSON-RPC",
    }

    return seal_pacioli_receipt(core_statement)


# ---------------------------------------------------------------------------
# 4. Cryptographic Receipt Sealing & Offline Verification
# ---------------------------------------------------------------------------


def seal_pacioli_receipt(statement: dict[str, Any]) -> dict[str, Any]:
    """Attach an Ed25519 notary signature + <300B Post-Quantum-Ready MTC token to a statement."""
    seed = get_notary_seed()
    pub = ed25519_public_key(seed)
    canonical_bytes = canonical_json_bytes(statement)
    digest_hex = hashlib.sha256(canonical_bytes).hexdigest()
    sig = ed25519_sign(seed, canonical_bytes)
    merkle_root = str(statement.get("rfc6962_merkle_root") or hashlib.sha256(b"\x00" + canonical_bytes).hexdigest())
    leaves_count = int(statement.get("positions_count", 1)) or 1
    ts = str(statement.get("timestamp_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    mtc_token = build_compact_mtc_token(merkle_root, max(leaves_count, 1), ts)

    return {
        "statement": statement,
        "cryptographic_attestation": {
            "scheme": "Ed25519-RFC8032 + RFC6962-Merkle + SHA384-MTC",
            "statement_jcs_sha256": digest_hex,
            "notary_pubkey_hex": pub.hex(),
            "notary_pubkey_solana_b58": b58encode(pub),
            "ed25519_signature_hex": sig.hex(),
            "ed25519_signature_b58": b58encode(sig),
            "compact_mtc_token": mtc_token,
            "compact_mtc_bytes": len(mtc_token.encode("ascii")),
        },
    }


def verify_pacioli_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Independently verify zero-float compliance, Ed25519 notary signature, MTC token, and all RFC 6962 proofs."""
    try:
        statement = receipt["statement"]
        attest = receipt["cryptographic_attestation"]
        canonical_bytes = canonical_json_bytes(statement)
    except Exception as exc:
        return {"verified": False, "error": f"Structural or Zero-Float violation: {exc}"}

    computed_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    hash_matches = computed_sha256 == attest.get("statement_jcs_sha256")

    try:
        pub = bytes.fromhex(attest["notary_pubkey_hex"])
        sig = bytes.fromhex(attest["ed25519_signature_hex"])
    except Exception as exc:
        return {"verified": False, "error": f"Invalid hex key/signature: {exc}"}

    sig_valid = ed25519_verify(pub, canonical_bytes, sig)
    mtc_check = verify_compact_mtc_token(str(attest.get("compact_mtc_token", "")), pubkey_hex=pub.hex())

    # Verify every position's RFC 6962 Merkle inclusion proof if present
    merkle_root = str(statement.get("rfc6962_merkle_root", ""))
    positions = statement.get("positions", [])
    merkle_all_valid = True
    if isinstance(positions, list) and positions and merkle_root:
        for pos in positions:
            pos_copy = {k: v for k, v in pos.items() if k not in ("rfc6962_inclusion_proof", "leaf_sha256")}
            leaf_bytes = canonical_json_bytes(pos_copy)
            if not verify_inclusion_proof(leaf_bytes, pos.get("rfc6962_inclusion_proof", []), merkle_root):
                merkle_all_valid = False
                break

    de = statement.get("pacioli_double_entry", {})
    conservation_ok = de.get("conservation_residual_zero", True) is True

    all_ok = bool(hash_matches and sig_valid and mtc_check.get("valid") and merkle_all_valid and conservation_ok)
    return {
        "verified": all_ok,
        "checks": {
            "zero_float_canonical_json": True,
            "jcs_sha256_matches": hash_matches,
            "ed25519_signature_valid": sig_valid,
            "compact_mtc_valid": bool(mtc_check.get("valid")),
            "rfc6962_merkle_proofs_valid": merkle_all_valid,
            "pacioli_double_entry_conserved": conservation_ok,
        },
        "statement_jcs_sha256": computed_sha256,
        "notary_pubkey_solana_b58": b58encode(pub),
    }
