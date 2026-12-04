# SPDX-License-Identifier: Apache-2.0
"""Streamable HTTP Model Context Protocol (MCP) Server for Pacioli Solana Veritas.

Exposes 4 read-only, zero-float analytical & cryptographic tools so any AI agent
can cross-verify CoinGecko market feeds against live Solana on-chain state without
IEEE-754 rounding drift.
"""

from __future__ import annotations

import json
from typing import Any

from pacioli_veritas import __version__
from pacioli_veritas.rational_engine import (
    quantify_ieee754_drift_benchmark,
    verify_pacioli_receipt,
)

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_solana_wallet_treasury",
        "description": (
            "Perform a live zero-float Pacioli double-entry treasury audit on any Solana "
            "Mainnet wallet address using Solana JSON-RPC (lamports & SPL tokens) valued "
            "against live CoinGecko USD prices, sealed with RFC 6962 Merkle proofs and Ed25519."
        ),
        "annotations": {
            "title": "Audit Solana Wallet Treasury (Zero-Float + CoinGecko)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "wallet_address": {
                    "type": "string",
                    "description": "Base58 32-byte Solana wallet or vault public key.",
                },
                "declared_liabilities_usd": {
                    "type": "string",
                    "default": "0",
                    "description": "Optional declared USD liabilities as an exact decimal string.",
                },
            },
            "required": ["wallet_address"],
        },
    },
    {
        "name": "audit_coingecko_solana_dex_spread",
        "description": (
            "Cross-verify CoinGecko global spot VWAP price, 24h volume, and market cap "
            "against live Solana on-chain DEX pool price and USD liquidity reserves in "
            "exact rational basis points (bps), detecting thin-book or basis-drift anomalies."
        ),
        "annotations": {
            "title": "Audit CoinGecko Spot vs Solana DEX Pool Spread",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "coin_id": {
                    "type": "string",
                    "default": "solana",
                    "description": "CoinGecko coin ID (e.g., 'solana', 'jupiter-exchange-solana', 'raydium', 'bonk', 'jito-governance-token', 'pyth-network').",
                }
            },
            "required": ["coin_id"],
        },
    },
    {
        "name": "quantify_ieee754_float_drift",
        "description": (
            "Measure exact rational valuation (p/q in Q) versus standard IEEE-754 float64 "
            "accumulation drift across multi-hop DeFi treasury splits and rebalances."
        ),
        "annotations": {
            "title": "Quantify IEEE-754 Float64 Drift vs Exact Rational",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "atomic_lamports": {"type": "integer", "default": 125000000000},
                "decimals": {"type": "integer", "default": 9},
                "spot_price_usd": {"type": "string", "default": "187.43192837"},
                "rebalance_hops": {"type": "integer", "default": 12},
            },
        },
    },
    {
        "name": "verify_pacioli_cryptographic_receipt",
        "description": (
            "Verify zero-float canonical JSON compliance, Ed25519 notary signature, "
            "compact SHA-384 MTC token, and RFC 6962 Merkle inclusion proofs on any Pacioli receipt."
        ),
        "annotations": {
            "title": "Verify Pacioli Cryptographic Receipt",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {
                    "type": "object",
                    "description": "Full Pacioli receipt JSON object containing 'statement' and 'cryptographic_attestation'.",
                }
            },
            "required": ["receipt"],
        },
    },
]


async def dispatch_mcp_jsonrpc(
    rpc_req: dict[str, Any],
    run_treasury_audit_fn: Any,
    run_dex_audit_fn: Any,
) -> dict[str, Any] | None:
    """Handle MCP JSON-RPC 2.0 requests (initialize, notifications, tools/list, tools/call, ping)."""
    method = rpc_req.get("method", "")
    req_id = rpc_req.get("id")
    params = rpc_req.get("params") or {}

    # Notifications carry no id and expect HTTP 202 with no JSON-RPC response body
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        requested_proto = str(params.get("protocolVersion") or "2025-06-18")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": requested_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "pacioli-solana-coingecko-veritas",
                    "version": __version__,
                },
                "instructions": (
                    "Zero-float exact-rational analytics server cross-verifying CoinGecko API "
                    "market data with live Solana Mainnet on-chain state."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if name == "audit_solana_wallet_treasury":
                res = await run_treasury_audit_fn(
                    wallet_address=str(args["wallet_address"]),
                    declared_liabilities_usd=str(args.get("declared_liabilities_usd", "0")),
                )
            elif name == "audit_coingecko_solana_dex_spread":
                res = await run_dex_audit_fn(coin_id=str(args.get("coin_id", "solana")))
            elif name == "quantify_ieee754_float_drift":
                res = quantify_ieee754_drift_benchmark(
                    atomic_lamports=int(args.get("atomic_lamports", 125000000000)),
                    decimals=int(args.get("decimals", 9)),
                    spot_price_usd_str=str(args.get("spot_price_usd", "187.43192837")),
                    rebalance_hops=int(args.get("rebalance_hops", 12)),
                )
            elif name == "verify_pacioli_cryptographic_receipt":
                res = verify_pacioli_receipt(args["receipt"])
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name!r}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }
