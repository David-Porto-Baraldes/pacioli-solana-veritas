# SPDX-License-Identifier: Apache-2.0
"""Live zero-float market and on-chain data connectors for CoinGecko & Solana RPC.

Crucial engineering invariant:
Every upstream HTTP JSON body is parsed with `json.loads(text, parse_float=str)` so
base-10 market prices and liquidity reserves from CoinGecko and Solana DEX pools
NEVER pass through IEEE-754 binary64 floating point before entering `fractions.Fraction`.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx

from pacioli_veritas.crypto_merkle import is_valid_solana_pubkey

_COIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

NATIVE_SOL_MINT = "So11111111111111111111111111111111111111112"
SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

# Canonical mapping of major Solana SPL Token Mints -> (Symbol, CoinGecko ID, Decimals)
KNOWN_SOLANA_SPL_MINTS: dict[str, tuple[str, str, int]] = {
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": ("USDC", "usd-coin", 6),
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": ("USDT", "tether", 6),
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN": ("JUP", "jupiter-exchange-solana", 6),
    "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R": ("RAY", "raydium", 6),
    "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263": ("BONK", "bonk", 5),
    "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL": ("JTO", "jito-governance-token", 9),
    "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3": ("PYTH", "pyth-network", 6),
    "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So": ("MSOL", "msol", 9),
    "27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4": ("JLP", "jupiter-perpetuals-liquidity-provider-token", 6),
    "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm": ("WIF", "dogwifcoin", 6),
}

COINGECKO_ID_TO_SOLANA_MINT: dict[str, tuple[str, str, int]] = {
    "solana": ("SOL", NATIVE_SOL_MINT, 9),
    **{cg_id: (sym, mint, dec) for mint, (sym, cg_id, dec) in KNOWN_SOLANA_SPL_MINTS.items()},
}


def parse_json_zero_float(raw_text: str) -> Any:
    """Parse JSON preserving all fractional numbers as exact base-10 strings."""
    return json.loads(raw_text, parse_float=str)


class TTLCache:
    """Lightweight bounded in-memory TTL cache with stale-on-rate-limit backup."""

    def __init__(self, ttl_seconds: int = 45, max_entries: int = 256) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._store: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        expires_at, val = entry
        if time.monotonic() > expires_at:
            return None
        return val

    def get_stale(self, key: str) -> Any | None:
        entry = self._store.get(key)
        return entry[1] if entry is not None else None

    def set(self, key: str, value: Any) -> None:
        if key not in self._store and len(self._store) >= self._max:
            oldest_key = next(iter(self._store))
            self._store.pop(oldest_key, None)
        self._store[key] = (time.monotonic() + self._ttl, value)


class CoinGeckoZeroFloatClient:
    """Dual-mode CoinGecko API client (Analyst/Pro API key, Demo key, or Public v3)."""

    def __init__(self, timeout_s: float = 10.0) -> None:
        self._timeout = timeout_s
        self._cache = TTLCache(ttl_seconds=45)

    @property
    def api_mode(self) -> str:
        if os.environ.get("COINGECKO_PRO_API_KEY", "").strip():
            return "pro_analyst"
        if os.environ.get("COINGECKO_DEMO_API_KEY", "").strip():
            return "demo_authenticated"
        return "public_v3"

    def _base_and_headers(self) -> tuple[str, dict[str, str]]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "PacioliSolanaVeritas/1.0 (+https://github.com/David-Porto-Baraldes/pacioli-solana-veritas)",
        }
        pro_key = os.environ.get("COINGECKO_PRO_API_KEY", "").strip()
        if pro_key:
            headers["x-cg-pro-api-key"] = pro_key
            return "https://pro-api.coingecko.com/api/v3", headers
        demo_key = os.environ.get("COINGECKO_DEMO_API_KEY", "").strip()
        if demo_key:
            headers["x-cg-demo-api-key"] = demo_key
            return "https://api.coingecko.com/api/v3", headers
        return "https://api.coingecko.com/api/v3", headers

    async def fetch_simple_prices(self, coin_ids: list[str]) -> dict[str, dict[str, str]]:
        """Fetch exact base-10 USD prices, 24h volumes, and market caps for `coin_ids`."""
        cleaned_ids: set[str] = set()
        for raw_cid in coin_ids:
            cid = raw_cid.strip().lower()
            if not cid:
                continue
            if not _COIN_ID_RE.match(cid):
                raise ValueError(f"Invalid CoinGecko coin_id format: {raw_cid!r}")
            cleaned_ids.add(cid)
        unique_ids = sorted(cleaned_ids)
        if not unique_ids:
            return {}
        joined = ",".join(unique_ids)
        cache_key = f"prices:{joined}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        base_url, headers = self._base_and_headers()
        params = {
            "ids": joined,
            "vs_currencies": "usd",
            "include_market_cap": "true",
            "include_24hr_vol": "true",
            "include_24hr_change": "true",
            "precision": "full",
        }
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.get(f"{base_url}/simple/price", headers=headers, params=params)
            if resp.status_code == 429:
                stale = self._cache.get_stale(cache_key)
                if stale is not None:
                    return stale
            resp.raise_for_status()
            raw_data = parse_json_zero_float(resp.text)

        normalized: dict[str, dict[str, str]] = {}
        for cid in unique_ids:
            item = raw_data.get(cid) or {}
            if "usd" not in item or item["usd"] is None:
                continue
            normalized[cid] = {
                "usd": str(item["usd"]),
                "usd_24h_vol": str(item.get("usd_24h_vol") or "0"),
                "usd_market_cap": str(item.get("usd_market_cap") or "0"),
                "usd_24h_change": str(item.get("usd_24h_change") or "0"),
            }
        self._cache.set(cache_key, normalized)
        return normalized

    async def fetch_solana_top_dex_pool(self, token_mint: str) -> dict[str, str] | None:
        """Fetch top Solana on-chain DEX pool price & reserve via CoinGecko Onchain / GeckoTerminal."""
        mint_clean = token_mint.strip()
        if not is_valid_solana_pubkey(mint_clean):
            raise ValueError(f"Invalid Solana token mint address: {token_mint!r}")
        token_mint = mint_clean
        cache_key = f"dexpool:{token_mint}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        pro_key = os.environ.get("COINGECKO_PRO_API_KEY", "").strip()
        if pro_key:
            url = f"https://pro-api.coingecko.com/api/v3/onchain/networks/solana/tokens/{token_mint}/pools"
            headers = {"Accept": "application/json", "x-cg-pro-api-key": pro_key}
        else:
            url = f"https://api.geckoterminal.com/api/v2/networks/solana/tokens/{token_mint}/pools"
            headers = {"Accept": "application/json;version=20230302"}

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.get(url, headers=headers, params={"page": "1"})
            if resp.status_code != 200:
                return None
            payload = parse_json_zero_float(resp.text)

        pools = payload.get("data") or []
        if not pools:
            return None

        canonical_counter_mints = {
            NATIVE_SOL_MINT,
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",  # USDC
            "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",  # USDT
        }

        best_pool = None
        best_score: tuple[int, int] = (-1, -1)
        target_tag = f"solana_{token_mint}"

        for candidate in pools:
            attrs = candidate.get("attributes") or {}
            rels = candidate.get("relationships") or {}
            base_id = str(rels.get("base_token", {}).get("data", {}).get("id") or "")
            quote_id = str(rels.get("quote_token", {}).get("data", {}).get("id") or "")
            if base_id != target_tag and quote_id != target_tag:
                continue
            counter_id = quote_id if base_id == target_tag else base_id
            counter_mint = counter_id.removeprefix("solana_")
            is_canonical_pair = 1 if counter_mint in canonical_counter_mints else 0
            vol_h24_str = str((attrs.get("volume_usd") or {}).get("h24") or "0").split(".")[0]
            vol_h24_int = int(vol_h24_str) if vol_h24_str.isdigit() else 0
            score = (is_canonical_pair, vol_h24_int)
            if score > best_score:
                best_score = score
                best_pool = candidate

        top = best_pool or pools[0]
        attrs = top.get("attributes") or {}
        rels = top.get("relationships") or {}
        quote_id = str(rels.get("quote_token", {}).get("data", {}).get("id") or "")
        if quote_id == target_tag:
            price_str = str(attrs.get("quote_token_price_usd") or "").strip()
        else:
            price_str = str(attrs.get("base_token_price_usd") or attrs.get("token_price_usd") or "").strip()

        reserve_str = str(attrs.get("reserve_in_usd") or "0").strip()
        pool_addr = str(attrs.get("address") or top.get("id") or "solana-pool")
        pool_name = str(attrs.get("name") or "Solana DEX Pool")
        if not price_str:
            return None
        result = {
            "pool_address": pool_addr,
            "pool_name": pool_name,
            "dex_price_usd": price_str,
            "reserve_usd": reserve_str,
        }
        self._cache.set(cache_key, result)
        return result


class SolanaMainnetRpcClient:
    """Zero-float Solana JSON-RPC connector reading confirmed lamports & SPL token accounts."""

    def __init__(self, rpc_url: str | None = None, timeout_s: float = 12.0) -> None:
        self.rpc_url = (rpc_url or os.environ.get("SOLANA_RPC_URL") or "https://api.mainnet-beta.solana.com").strip()
        self._timeout = timeout_s
        self._cache = TTLCache(ttl_seconds=25)

    async def fetch_wallet_holdings(self, wallet_address: str) -> dict[str, Any]:
        """Fetch confirmed native SOL lamports + tracked SPL token atomic balances for `wallet_address`."""
        addr = wallet_address.strip()
        if not is_valid_solana_pubkey(addr):
            raise ValueError(f"Invalid Solana Base58 Ed25519 public key: {addr!r}")

        cached = self._cache.get(f"sol:{addr}")
        if cached is not None:
            return cached

        batch_rpc = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getBalance",
                "params": [addr, {"commitment": "confirmed"}],
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "getTokenAccountsByOwner",
                "params": [
                    addr,
                    {"programId": SPL_TOKEN_PROGRAM},
                    {"encoding": "jsonParsed", "commitment": "confirmed"},
                ],
            },
        ]
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(
                self.rpc_url,
                headers={"Content-Type": "application/json"},
                content=json.dumps(batch_rpc),
            )
            resp.raise_for_status()
            rpc_items = parse_json_zero_float(resp.text)

        by_id = {int(item["id"]): item for item in rpc_items if isinstance(item, dict) and "id" in item}
        bal_res = by_id.get(1, {}).get("result") or {}
        tok_res = by_id.get(2, {}).get("result") or {}

        slot = int(bal_res.get("context", {}).get("slot") or 0)
        sol_lamports = int(bal_res.get("value") or 0)

        spl_totals: dict[str, int] = {}
        for acct in tok_res.get("value") or []:
            info = (
                acct.get("account", {})
                .get("data", {})
                .get("parsed", {})
                .get("info", {})
            )
            mint = str(info.get("mint") or "")
            raw_amt = int(info.get("tokenAmount", {}).get("amount") or "0")
            if mint in KNOWN_SOLANA_SPL_MINTS and raw_amt > 0:
                spl_totals[mint] = spl_totals.get(mint, 0) + raw_amt

        out = {
            "wallet_address": addr,
            "solana_slot": slot,
            "native_sol_lamports": sol_lamports,
            "spl_atomic_balances": spl_totals,
        }
        self._cache.set(f"sol:{addr}", out)
        return out
