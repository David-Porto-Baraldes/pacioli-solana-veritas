# ⚖️ Pacioli Solana & CoinGecko Veritas (`v1.0.0`)

**Zero-Float Exact-Rational ($\mathbb{Q}$) Treasury Analytics Dashboard & Streamable HTTP MCP Server for Solana + CoinGecko**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-emerald.svg)](./LICENSE)
[![Data: Powered by CoinGecko API](https://img.shields.io/badge/Data-Powered_by_CoinGecko_API-8dc63f)](https://www.coingecko.com/en/api)
[![Network: Solana Mainnet-Beta](https://img.shields.io/badge/Solana-Mainnet_JSON--RPC-9945ff)](https://solana.com)
[![Protocol: MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable_HTTP_2025--06--18-gold)](./pacioli_veritas/mcp_server.py)

> **Superteam Earn × CoinGecko `Long Tail` Hackathon Declaration (`Analytics, Data & Media` Track):**
> `100%` of this standalone repository (`pacioli-solana-veritas`) was designed and built **from scratch starting December 4, 2026** (within the Dec 1 – Dec 15, 2026 build window) under the open-source **Apache-2.0** license. Market & on-chain pool data are proudly **[Powered by CoinGecko API](https://www.coingecko.com/en/api)**.
>
> - **🌐 Live Production Dashboard (`pro_analyst` active):** https://pacioli-solana-veritas-952479300704.europe-west1.run.app
> - **🎬 2-Minute Live Mainnet Demo Video:** https://youtu.be/A9b-Zkux4d8
> - **🤖 Live Streamable HTTP MCP Server:** `https://pacioli-solana-veritas-952479300704.europe-west1.run.app/mcp` (`/.well-known/mcp.json`)

---

## 📸 Live Production Screenshots (Solana Mainnet + CoinGecko Analyst Pro)

### 1. Full Analytics Observatory & Cryptographic Receipt (`6/6` Verified)
![Pacioli Solana & CoinGecko Veritas — Full Dashboard](./docs/dashboard-live-mainnet.png)

### 2. Phantom Wallet `Ed25519` Ownership Proof + `CoinGecko (pro_analyst)` Zero-Float Treasury Audit
![Phantom Ed25519 Verified + CoinGecko Pro Analyst Treasury Audit](./docs/solana-ed25519-pro-analyst.png)

### 3. Live Solana DEX Pool Spread (`JUP / SOL`) & 24-Hop `IEEE-754` Float64 Drift Proof
![Solana DEX Pool Integrity & MCP Server](./docs/dex-spread-and-mcp-tools.png)

---

## 🎯 The Problem: Silent IEEE-754 Floating-Point Drift & Unverified Analytics in DeFi / AI

Standard crypto dashboards and AI agents parse market prices and token balances using IEEE-754 `float64` numbers (`0.1 + 0.2 != 0.3`). Across multi-hop Solana swaps, large SPL treasury valuations (`lamports` at $10^9$ scale), and CEX-vs-DEX basis checks:
1. **IEEE-754 rounding errors** accumulate silently, breaking double-entry accounting identities ($\text{Assets} - \text{Liabilities} - \text{Equity} \neq 0$).
2. **AI agents hallucinate or misread liquidity depth**, falling prey to thin or single-sided fake Solana DEX pools and Spot-vs-DEX price divergence.
3. **Analytics outputs lack cryptographic provenance** — screenshots and raw JSON responses can be altered with zero audit trail.

---

## How Coingecko API is used

CoinGecko API is the core market and DEX pricing oracle powering every calculation in `Pacioli Solana & CoinGecko Veritas` ([`pacioli_veritas/live_feeds.py`](./pacioli_veritas/live_feeds.py)):

1. **Complimentary `Analyst Pro` Tier (`https://pro-api.coingecko.com/api/v3` via `x-cg-pro-api-key`, with automatic fallback to Demo/Public v3):**
   - **`GET /simple/price?precision=full&include_market_cap=true&include_24hr_vol=true&include_24hr_change=true`**: Fetches full-precision USD spot prices, 24h global trading volumes, and market caps in a single batched request for native `SOL` and tracked Solana SPL tokens (`USDC`, `USDT`, `JUP`, `RAY`, `BONK`, `JTO`, `PYTH`, `MSOL`, `JLP`, `WIF`).
   - **`GET /onchain/networks/solana/tokens/{mint}/pools`**: Queries live Solana on-chain DEX liquidity pools (`base_token_price_usd`, `quote_token_price_usd`, `reserve_in_usd`, and 24h pool volume), automatically ranking canonical `USDC`/`USDT`/`SOL` pairs by real 24h traded volume to filter out single-sided liquidity-spoofing pools and compute exact Spot-vs-DEX basis-point (`bps`) divergence.
2. **Zero-Float Ingestion (`parse_float=str`):**
   Every raw HTTP JSON payload from CoinGecko is parsed with `json.loads(resp.text, parse_float=str)` so exact base-10 decimal digits enter Python's `fractions.Fraction` ($p/q \in \mathbb{Q}$) without ever touching IEEE-754 binary floating-point.
3. **Bounded TTL Caching & Official Attribution:**
   Includes an in-memory TTL cache (`45s`) with stale-on-429 protection and prominent **`Data Powered by CoinGecko API`** attribution links in the UI header, footer, MCP discovery manifest, and signed cryptographic receipts.

---

## How Solana is used

Solana Mainnet-Beta is integrated across both on-chain state verification and client/server cryptography ([`pacioli_veritas/live_feeds.py`](./pacioli_veritas/live_feeds.py) & [`pacioli_veritas/crypto_merkle.py`](./pacioli_veritas/crypto_merkle.py)):

1. **Live Solana Mainnet-Beta JSON-RPC (`getBalance` & `getTokenAccountsByOwner`):**
   Executes batched `confirmed`-commitment RPC calls to read the exact Solana Mainnet `slot`, native `lamports` ($10^9$ per `SOL`), and `jsonParsed` SPL Token Program (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`) atomic token balances and decimals for any Solana wallet or protocol reserve vault (e.g., Raydium AMM Vault, Marinade Reserve Authority, or any user wallet).
2. **Interactive Solana Browser Wallet Connect & `Ed25519` Signature Proof (`Phantom` / `Solflare`):**
   Users connect their Solana wallet in the dashboard (`window.solana` / `window.solflare`), audit their own live wallet in one click, and sign a timestamped UTF-8 ownership challenge (`signMessage`) verified mathematically on the backend by our pure-stdlib **RFC 8032 `Ed25519` + `Base58`** implementation (`POST /api/v1/verify/wallet-signature`).
3. **Solana-Compatible `Ed25519` + `RFC 6962` Merkle Audit Receipts:**
   Every Pacioli double-entry treasury balance sheet ($\text{Assets} - \text{Liabilities} - \text{Net Equity} = 0/1$, exact portfolio weights $\sum w_i = 1/1$, HHI concentration, and 24h slippage footprint in `bps`) is sealed into a domain-separated **RFC 6962 Merkle Tree**, signed with **Ed25519** (exported in Solana Base58), and paired with a `<300-byte` SHA-384 Merkle Tree Credential (`MTC`).

---

## 🏗️ Architecture

```
+-----------------------+       +-----------------------------------+
|  CoinGecko Pro API v3 |       |    Solana Mainnet-Beta JSON-RPC   |
| /simple/price (full)  |       | getBalance (Slot & Lamports) +    |
| /onchain/.../pools    |       | getTokenAccountsByOwner (SPL)     |
+-----------+-----------+       +-----------------+-----------------+
            |  json.loads(..., parse_float=str)   |
            +------------------+------------------+
                               v
        +----------------------------------------------+
        |   Pacioli Exact-Rational Engine (p/q in Q)   |
        | - Assets - Liabilities - Equity == 0/1       |
        | - Exact Portfolio Weights (sum w_i == 1/1)   |
        | - HHI Concentration & 24h Slippage bps       |
        | - IEEE-754 Float64 Drift Benchmark           |
        +----------------------+-----------------------+
                               v
        +----------------------------------------------+
        |  Cryptographic Notary (Pure-Stdlib Python)   |
        | - RFC 6962 Binary Merkle Inclusion Proofs    |
        | - RFC 8032 Ed25519 Signature + Solana Base58 |
        | - Compact <300B SHA-384 MTC Token            |
        +-----------+----------------------+-----------+
                    |                      |
                    v                      v
     +---------------------------+  +--------------------------+
     | Interactive Web Dashboard |  | Streamable HTTP /mcp     |
     | Phantom/Solflare Connect  |  | 4 Zero-Float Agent Tools |
     +---------------------------+  +--------------------------+
```

---

## 🚀 Quickstart (Reproducible Setup in 30 Seconds)

```bash
# 1. Clone the repository & enter directory
git clone https://github.com/David-Porto-Baraldes/pacioli-solana-veritas.git
cd pacioli-solana-veritas

# 2. Install lightweight dependencies (Python 3.11+)
pip install -r requirements.txt

# 3. Copy `.env.example` (works out-of-the-box with public v3; add your CoinGecko Analyst Pro key for 500 RPM)
cp .env.example .env
# Optional: export COINGECKO_PRO_API_KEY="your_analyst_key_here"

# 4. Run the 10-test unit, security & cryptographic suite
pytest -v

# 5. Start the Analytics Dashboard + REST API + /mcp Server
uvicorn pacioli_veritas.app:app --reload --port 8080
```

Then open **http://localhost:8080** in your browser!

---

## 🔌 MCP Server Tools (`POST /mcp`)

Connect any MCP client (Claude Code, Cursor, Antigravity, Gemini) to `https://pacioli-solana-veritas-952479300704.europe-west1.run.app/mcp` (or `http://localhost:8080/mcp`):
1. `audit_solana_wallet_treasury` — Live zero-float Pacioli double-entry balance sheet + Merkle & Ed25519 receipt for any Solana wallet.
2. `audit_coingecko_solana_dex_spread` — Exact rational basis-point (`bps`) cross-check between CoinGecko global VWAP and Solana DEX pool reserves.
3. `quantify_ieee754_float_drift` — Exact rational vs IEEE-754 `float64` multi-hop drift benchmark.
4. `verify_pacioli_cryptographic_receipt` — Deterministic 6-point verification of any sealed Pacioli receipt.

---

## 📜 Attribution & License

- **Market & Onchain DEX Data:** [Powered by CoinGecko API](https://www.coingecko.com/en/api)
- **Author:** David Porto Baraldés ([Homo Universalis](https://homouniversalis.ai))
- **License:** Apache License 2.0 ([`LICENSE`](./LICENSE))
