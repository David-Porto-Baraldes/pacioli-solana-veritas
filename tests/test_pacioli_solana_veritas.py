# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit, cryptographic, and MCP integration test suite."""

from __future__ import annotations

from fractions import Fraction
import hashlib

from fastapi.testclient import TestClient
import pytest

from pacioli_veritas.app import app
from pacioli_veritas.crypto_merkle import (
    b58decode,
    b58encode,
    build_compact_mtc_token,
    canonical_json_bytes,
    compute_inclusion_proof,
    compute_merkle_root,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    is_valid_solana_pubkey,
    verify_compact_mtc_token,
    verify_inclusion_proof,
    verify_solana_wallet_signature,
)
from pacioli_veritas.live_feeds import parse_json_zero_float
from pacioli_veritas.rational_engine import (
    audit_solana_treasury_portfolio,
    audit_spot_vs_dex_integrity,
    parse_exact_rational,
    quantify_ieee754_drift_benchmark,
    verify_pacioli_receipt,
)


def test_zero_float_law_rejects_python_floats() -> None:
    with pytest.raises(TypeError, match="Zero-Float Law"):
        canonical_json_bytes({"price": 185.42})
    with pytest.raises(TypeError, match="Zero-Float Law"):
        parse_exact_rational(185.42)


def test_parse_json_zero_float_preserves_exact_decimal_digits() -> None:
    raw = '{"solana":{"usd":187.1234567890123456789,"usd_24h_vol":4918273645.99}}'
    parsed = parse_json_zero_float(raw)
    assert isinstance(parsed["solana"]["usd"], str)
    assert parsed["solana"]["usd"] == "187.1234567890123456789"
    q = parse_exact_rational(parsed["solana"]["usd"])
    assert q == Fraction(1871234567890123456789, 10**19)


def test_solana_base58_and_ed25519_wallet_signature_roundtrip() -> None:
    seed = hashlib.sha256(b"test-solana-wallet-seed").digest()
    pub = ed25519_public_key(seed)
    pub_b58 = b58encode(pub)
    assert is_valid_solana_pubkey(pub_b58)
    assert b58decode(pub_b58) == pub

    challenge = f"Pacioli Solana Veritas Ownership Proof | Wallet: {pub_b58}"
    sig = ed25519_sign(seed, challenge.encode("utf-8"))
    assert ed25519_verify(pub, challenge.encode("utf-8"), sig)

    res = verify_solana_wallet_signature(pub_b58, challenge, b58encode(sig))
    assert res["valid"] is True

    # Tampered message must fail
    bad = verify_solana_wallet_signature(pub_b58, challenge + "!", b58encode(sig))
    assert bad["valid"] is False


def test_rfc6962_merkle_tree_and_compact_mtc_under_300_bytes() -> None:
    leaves = [canonical_json_bytes({"idx": str(i), "v": str(i * 108)}) for i in range(7)]
    root_hex = compute_merkle_root(leaves).hex()
    for idx, leaf in enumerate(leaves):
        proof = compute_inclusion_proof(leaves, idx)
        assert verify_inclusion_proof(leaf, proof, root_hex) is True
        assert verify_inclusion_proof(leaf + b"x", proof, root_hex) is False

    mtc = build_compact_mtc_token(root_hex, len(leaves), "2026-12-04T15:00:00Z")
    assert len(mtc.encode("ascii")) < 300
    v = verify_compact_mtc_token(mtc)
    assert v["valid"] is True


def test_pacioli_treasury_conservation_and_tamper_detection() -> None:
    positions = [
        {
            "symbol": "SOL",
            "coin_id": "solana",
            "mint": "So11111111111111111111111111111111111111112",
            "raw_amount": 25_500_000_000,  # 25.5 SOL
            "decimals": 9,
            "price_usd": "200.00",
            "volume_24h_usd": "3500000000.00",
        },
        {
            "symbol": "USDC",
            "coin_id": "usd-coin",
            "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "raw_amount": 4_900_000_000,  # 4,900 USDC
            "decimals": 6,
            "price_usd": "1.00",
            "volume_24h_usd": "6000000000.00",
        },
    ]
    receipt = audit_solana_treasury_portfolio(
        wallet_address="5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1",
        solana_slot=312_000_108,
        positions=positions,
        declared_liabilities_usd="1000.00",
    )
    de = receipt["statement"]["pacioli_double_entry"]
    # 25.5 * 200 = 5100; + 4900 = 10,000.00 total assets; - 1000 debt = 9,000.00 net equity
    assert de["total_assets_usd"]["decimal"] == "10000.000000"
    assert de["net_equity_usd"]["decimal"] == "9000.000000"
    assert de["conservation_residual_zero"] is True
    assert de["weights_sum_to_unity"] is True

    ver = verify_pacioli_receipt(receipt)
    assert ver["verified"] is True
    assert all(ver["checks"].values())

    # Tamper with total_assets_usd by 1 micro-cent -> Ed25519 & SHA-256 must catch it
    receipt["statement"]["pacioli_double_entry"]["total_assets_usd"]["decimal"] = "10000.000001"
    tampered = verify_pacioli_receipt(receipt)
    assert tampered["verified"] is False


def test_spot_vs_dex_spread_and_anomaly_flags() -> None:
    clean = audit_spot_vs_dex_integrity(
        coin_id="solana",
        symbol="SOL",
        coingecko_spot_usd="200.00",
        coingecko_volume_24h_usd="2500000000",
        coingecko_market_cap_usd="95000000000",
        dex_pool_price_usd="200.20",  # 10 bps spread
        dex_reserve_usd="15000000",
    )
    assert clean["verdict"] == "VERIFIED_CLEAN"
    assert clean["solana_dex_cross_check"]["spot_dex_spread_bps"]["decimal"] == "10.0000"

    risky = audit_spot_vs_dex_integrity(
        coin_id="thin-token",
        symbol="THIN",
        coingecko_spot_usd="1.00",
        coingecko_volume_24h_usd="5000000",
        coingecko_market_cap_usd="1000000",  # 500% turnover
        dex_pool_price_usd="1.03",  # 300 bps divergence
        dex_reserve_usd="12000",  # < $25k thin pool
    )
    assert risky["verdict"] == "ELEVATED_RISK"
    assert len(risky["anomalies"]) == 3


def test_fastapi_dashboard_and_mcp_jsonrpc_endpoints() -> None:
    client = TestClient(app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "Powered by CoinGecko API" in r_home.text

    r_health = client.get("/healthz")
    assert r_health.status_code == 200
    assert r_health.json()["mcp_tools_count"] == 4

    # MCP initialize
    r_init = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
    )
    assert r_init.status_code == 200
    assert r_init.json()["result"]["serverInfo"]["name"] == "pacioli-solana-coingecko-veritas"

    # MCP tools/list
    r_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = r_list.json()["result"]["tools"]
    assert len(tools) == 4

    # MCP tools/call -> quantify_ieee754_float_drift
    r_call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "quantify_ieee754_float_drift",
                "arguments": {"atomic_lamports": 125000000000, "decimals": 9, "spot_price_usd": "187.43192837", "rebalance_hops": 12},
            },
        },
    )
    assert r_call.status_code == 200
    assert r_call.json()["result"]["isError"] is False


def test_security_input_validation_blocks_path_traversal_and_invalid_keys() -> None:
    import asyncio
    from pacioli_veritas.live_feeds import CoinGeckoZeroFloatClient, SolanaMainnetRpcClient

    cg = CoinGeckoZeroFloatClient()
    sol = SolanaMainnetRpcClient()

    with pytest.raises(ValueError, match="Invalid CoinGecko coin_id"):
        asyncio.run(cg.fetch_simple_prices(["../../etc/passwd"]))

    with pytest.raises(ValueError, match="Invalid CoinGecko coin_id"):
        asyncio.run(cg.fetch_simple_prices(["solana?inject=1"]))

    with pytest.raises(ValueError, match="Invalid Solana token mint"):
        asyncio.run(cg.fetch_solana_top_dex_pool("../not-a-mint"))

    with pytest.raises(ValueError, match="Invalid Solana Base58"):
        asyncio.run(sol.fetch_wallet_holdings("0OIl_invalid_base58"))


def test_adversarial_merkle_and_mtc_mutation_kills() -> None:
    positions = [
        {
            "symbol": "SOL",
            "coin_id": "solana",
            "mint": "So11111111111111111111111111111111111111112",
            "raw_amount": 1_000_000_000,
            "decimals": 9,
            "price_usd": "150.25",
            "volume_24h_usd": "1000000",
        }
    ]
    receipt = audit_solana_treasury_portfolio(
        wallet_address="5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1",
        solana_slot=100,
        positions=positions,
    )
    assert verify_pacioli_receipt(receipt)["verified"] is True

    # Mutate compact MTC signature byte
    bad_mtc = dict(receipt)
    bad_mtc["cryptographic_attestation"] = dict(receipt["cryptographic_attestation"])
    tok = bad_mtc["cryptographic_attestation"]["compact_mtc_token"]
    bad_mtc["cryptographic_attestation"]["compact_mtc_token"] = tok[:-2] + ("AA" if tok[-2:] != "AA" else "BB")
    assert verify_pacioli_receipt(bad_mtc)["verified"] is False


def test_mcp_notifications_and_batch_and_discovery() -> None:
    client = TestClient(app)

    disc = client.get("/.well-known/mcp.json")
    assert disc.status_code == 200
    assert len(disc.json()["tools"]) == 4

    # Notification returns HTTP 202 with empty body
    notif = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert notif.status_code == 202

    # Unknown tool returns isError=False JSON-RPC error -32601
    unk = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "nonexistent", "arguments": {}}},
    )
    assert unk.status_code == 200
    assert unk.json()["error"]["code"] == -32601

    # Invalid treasury address via REST returns HTTP 400 (never 500)
    bad_tr = client.post("/api/v1/audit/treasury", json={"wallet_address": "not-valid-solana"})
    assert bad_tr.status_code == 400
