# SPDX-License-Identifier: Apache-2.0
"""FastAPI application for Pacioli Solana & CoinGecko Veritas.

Serves:
- Interactive Analytics Dashboard (`GET /`) with official CoinGecko attribution & Solana wallet connect
- REST Zero-Float Analytics API (`/api/v1/*`)
- Streamable HTTP Model Context Protocol server (`POST /mcp`, `GET /.well-known/mcp.json`)
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from pacioli_veritas import __version__
from pacioli_veritas.crypto_merkle import verify_solana_wallet_signature
from pacioli_veritas.live_feeds import (
    COINGECKO_ID_TO_SOLANA_MINT,
    KNOWN_SOLANA_SPL_MINTS,
    NATIVE_SOL_MINT,
    CoinGeckoZeroFloatClient,
    SolanaMainnetRpcClient,
)
from pacioli_veritas.mcp_server import MCP_TOOLS, dispatch_mcp_jsonrpc
from pacioli_veritas.rational_engine import (
    audit_solana_treasury_portfolio,
    audit_spot_vs_dex_integrity,
    quantify_ieee754_drift_benchmark,
    seal_pacioli_receipt,
    verify_pacioli_receipt,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Curated real Solana Mainnet public ecosystem vaults/programs for 1-click live demo auditing
CURATED_SOLANA_PRESETS: list[dict[str, str]] = [
    {
        "label": "Raydium Liquidity Vault (SOL/USDC Mainnet)",
        "address": "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1",
        "description": "High-volume Raydium AMM authority holding live SOL & SPL reserves.",
    },
    {
        "label": "Marinade Finance Reserve Authority",
        "address": "Du3Ysj1wKbxPKkuPPnvzQLQh8oMSVifs3jGZjJWXFmHN",
        "description": "Liquid staking reserve account verifiable via Solana JSON-RPC.",
    },
    {
        "label": "Solana System Fee / Treasury Benchmark",
        "address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
        "description": "Large institutional hot treasury holding native SOL & major SPL tokens.",
    },
]

SUPPORTED_TOKENS: list[dict[str, str]] = [
    {"coin_id": cid, "symbol": sym, "mint": mint, "decimals": str(dec)}
    for cid, (sym, mint, dec) in COINGECKO_ID_TO_SOLANA_MINT.items()
]

cg_client = CoinGeckoZeroFloatClient()
solana_client = SolanaMainnetRpcClient()

app = FastAPI(
    title="Pacioli Solana & CoinGecko Veritas",
    version=__version__,
    description=(
        "Zero-Float Exact-Rational Analytics Dashboard & MCP Server cross-verifying "
        "CoinGecko market feeds with live Solana Mainnet on-chain state."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Core Async Audit Workflows (Shared by REST & MCP)
# ---------------------------------------------------------------------------


async def execute_live_treasury_audit(
    wallet_address: str,
    declared_liabilities_usd: str = "0",
) -> dict[str, Any]:
    """Fetch live Solana Mainnet balances + CoinGecko prices and seal a zero-float Pacioli receipt."""
    holdings = await solana_client.fetch_wallet_holdings(wallet_address)
    spl_balances: dict[str, int] = holdings["spl_atomic_balances"]

    coin_ids_needed = ["solana"]
    for mint in spl_balances:
        if mint in KNOWN_SOLANA_SPL_MINTS:
            coin_ids_needed.append(KNOWN_SOLANA_SPL_MINTS[mint][1])

    prices = await cg_client.fetch_simple_prices(coin_ids_needed)
    if "solana" not in prices:
        raise RuntimeError("CoinGecko API did not return a valid USD quote for 'solana'")

    positions: list[dict[str, Any]] = [
        {
            "symbol": "SOL",
            "coin_id": "solana",
            "mint": NATIVE_SOL_MINT,
            "raw_amount": holdings["native_sol_lamports"],
            "decimals": 9,
            "price_usd": prices["solana"]["usd"],
            "volume_24h_usd": prices["solana"]["usd_24h_vol"],
        }
    ]

    for mint, raw_amt in sorted(spl_balances.items()):
        sym, cid, dec = KNOWN_SOLANA_SPL_MINTS[mint]
        if cid in prices:
            positions.append({
                "symbol": sym,
                "coin_id": cid,
                "mint": mint,
                "raw_amount": raw_amt,
                "decimals": dec,
                "price_usd": prices[cid]["usd"],
                "volume_24h_usd": prices[cid]["usd_24h_vol"],
            })

    receipt = audit_solana_treasury_portfolio(
        wallet_address=holdings["wallet_address"],
        solana_slot=holdings["solana_slot"],
        positions=positions,
        declared_liabilities_usd=declared_liabilities_usd,
    )
    receipt["statement"]["coingecko_api_mode"] = cg_client.api_mode
    # Re-seal so coingecko_api_mode is covered by the Ed25519 + JCS SHA-256 signature
    return seal_pacioli_receipt(receipt["statement"])


async def execute_live_dex_spread_audit(coin_id: str = "solana") -> dict[str, Any]:
    """Cross-verify CoinGecko global spot VWAP vs live Solana DEX pool reserves & price."""
    cid = coin_id.strip().lower()
    prices = await cg_client.fetch_simple_prices([cid])
    if cid not in prices:
        raise ValueError(f"Unknown or unquoted CoinGecko coin_id: {cid!r}")

    quote = prices[cid]
    sym, mint, _ = COINGECKO_ID_TO_SOLANA_MINT.get(cid, (cid.upper()[:6], "", 9))
    dex_pool = await cg_client.fetch_solana_top_dex_pool(mint) if mint else None

    audit = audit_spot_vs_dex_integrity(
        coin_id=cid,
        symbol=sym,
        coingecko_spot_usd=quote["usd"],
        coingecko_volume_24h_usd=quote["usd_24h_vol"],
        coingecko_market_cap_usd=quote["usd_market_cap"],
        dex_pool_price_usd=dex_pool["dex_price_usd"] if dex_pool else None,
        dex_reserve_usd=dex_pool["reserve_usd"] if dex_pool else None,
        dex_pool_address=dex_pool["pool_address"] if dex_pool else None,
    )
    if dex_pool and "pool_name" in dex_pool:
        audit["solana_dex_cross_check"]["pool_name"] = dex_pool["pool_name"]

    statement = {
        "standard": "PACIOLI-SPOT-DEX-VERITAS-v1.0",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "coingecko_api_mode": cg_client.api_mode,
        "market_24h_change_pct": quote.get("usd_24h_change", "0"),
        "audit": audit,
        "attribution": "Market & Onchain DEX data powered by CoinGecko API (https://www.coingecko.com/en/api)",
    }
    return seal_pacioli_receipt(statement)


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------


class TreasuryAuditRequest(BaseModel):
    wallet_address: str = Field(..., description="Solana Base58 public key")
    declared_liabilities_usd: str = Field(default="0", description="Exact decimal USD liabilities")


class ReceiptVerifyRequest(BaseModel):
    receipt: dict[str, Any]


class WalletSignatureVerifyRequest(BaseModel):
    pubkey_b58: str
    message_utf8: str
    signature_b58: str


# ---------------------------------------------------------------------------
# HTTP Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "pacioli-solana-coingecko-veritas",
        "version": __version__,
        "coingecko_api_mode": cg_client.api_mode,
        "solana_rpc": solana_client.rpc_url,
        "mcp_tools_count": len(MCP_TOOLS),
    }


@app.get("/.well-known/mcp.json")
async def mcp_discovery() -> dict[str, Any]:
    return {
        "name": "pacioli-solana-coingecko-veritas",
        "version": __version__,
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "tools": [t["name"] for t in MCP_TOOLS],
        "attribution": "Powered by CoinGecko API & Solana JSON-RPC",
    }


@app.get("/api/v1/presets")
async def list_presets() -> dict[str, Any]:
    return {
        "solana_wallets": CURATED_SOLANA_PRESETS,
        "supported_tokens": SUPPORTED_TOKENS,
        "coingecko_api_mode": cg_client.api_mode,
    }


@app.post("/api/v1/audit/treasury")
async def api_audit_treasury(body: TreasuryAuditRequest) -> JSONResponse:
    try:
        receipt = await execute_live_treasury_audit(
            wallet_address=body.wallet_address,
            declared_liabilities_usd=body.declared_liabilities_usd,
        )
        return JSONResponse(receipt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Upstream feed error: {exc}") from exc


@app.get("/api/v1/audit/dex-spread")
async def api_audit_dex_spread(
    coin_id: str = Query(default="solana", description="CoinGecko token ID"),
) -> JSONResponse:
    try:
        receipt = await execute_live_dex_spread_audit(coin_id=coin_id)
        return JSONResponse(receipt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Upstream feed error: {exc}") from exc


@app.get("/api/v1/audit/float-drift")
async def api_float_drift(
    atomic_lamports: int = Query(default=125000000000, ge=0),
    decimals: int = Query(default=9, ge=0, le=18),
    spot_price_usd: str = Query(default="187.43192837"),
    rebalance_hops: int = Query(default=12, ge=1, le=200),
) -> dict[str, Any]:
    try:
        return quantify_ieee754_drift_benchmark(
            atomic_lamports=atomic_lamports,
            decimals=decimals,
            spot_price_usd_str=spot_price_usd,
            rebalance_hops=rebalance_hops,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/verify/receipt")
async def api_verify_receipt(body: ReceiptVerifyRequest) -> dict[str, Any]:
    return verify_pacioli_receipt(body.receipt)


@app.post("/api/v1/verify/wallet-signature")
async def api_verify_wallet_signature(body: WalletSignatureVerifyRequest) -> dict[str, Any]:
    return verify_solana_wallet_signature(
        pubkey_b58=body.pubkey_b58,
        message_utf8=body.message_utf8,
        signature_b58=body.signature_b58,
    )


@app.post("/mcp")
async def mcp_endpoint(request: Request) -> Response:
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )

    if isinstance(payload, list):
        responses = []
        for item in payload:
            res = await dispatch_mcp_jsonrpc(item, execute_live_treasury_audit, execute_live_dex_spread_audit)
            if res is not None:
                responses.append(res)
        if not responses:
            return Response(status_code=202)
        return JSONResponse(responses)

    res = await dispatch_mcp_jsonrpc(payload, execute_live_treasury_audit, execute_live_dex_spread_audit)
    if res is None:
        return Response(status_code=202)
    return JSONResponse(res)
