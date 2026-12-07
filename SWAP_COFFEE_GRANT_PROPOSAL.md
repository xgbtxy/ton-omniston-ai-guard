# swap.coffee Ecosystem Grant Proposal — TON Cross-Aggregator AI Guard (`v1.1.1`)

- **Program**: swap.coffee Developer & Ecosystem Grant Program
- **Project Name**: `TON Omniston AI Guard` (`v1.1.1` — `swap.coffee` Aggregator & TokensDB Cross-Quote Guard)
- **Repository (MIT Open Source)**: `https://github.com/xgbtxy/ton-omniston-ai-guard`
- **Live Interactive Terminal**: `https://xgbtxy.github.io/ton-omniston-ai-guard/`
- **Official MCP Registry (Verified Live)**: `https://registry.modelcontextprotocol.io/v0.1/servers?search=ton-omniston-ai-guard` (`io.github.xgbtxy/ton-omniston-ai-guard`, `.mcpb` bundle)
- **Glama MCP Directory (Verified Live)**: `https://glama.ai/mcp/servers/xgbtxy/ton-omniston-ai-guard`
- **Total Grant Request**: **$7,500 in TON / USDT (on TON)** across 3 verifiable milestones
- **License**: 100% MIT Open Source (zero external npm runtime dependencies)

---

## 1. Problem Statement

AI trading agents, Telegram bots, and MCP-enabled developer environments (Claude Desktop, Cursor, Windsurf, autonomous TON agents) increasingly execute Jetton swaps programmatically. On TON's asynchronous sharded architecture, automated execution without deterministic pre-signature verification exposes users and agents to four concrete risks:

1. **Unverified Single-Venue Quotes**: Relying on a single liquidity source without cross-checking `swap.coffee`'s multi-DEX router (`backend.swap.coffee/v1/route`) leaves agents blind to venue price divergence, split-route execution gains, or stale pool reserves.
2. **Async Multi-Hop / Multi-Split Failure Surface**: Complex TON routes (`paths` with nested `next` hops across `stonfi_v2`, `dedust`, and secondary pools) require explicit hop/split bounds, `fully_fulfilled` leg verification, and accurate `recommended_gas` budgeting before signing.
3. **Unverified Mintable or Malicious Jettons**: Newly deployed TON Jettons frequently retain active `mintable=true` admin keys, extreme holder concentration, or low liquidity lock ratios that `swap.coffee` TokensDB (`tokens.swap.coffee/api/v3/jettons`) surfaces via `verification` (`WHITELISTED` / `COMMUNITY` / `UNKNOWN` / `BLACKLISTED`) and `market_stats.trust_score` (`0..100`).
4. **Adversarial LLM Tool Inputs**: Hallucinated or malformed agent tool calls (`NaN`, `Infinity`, negative slippage, or unbounded route graphs) must fail closed before constructing any TonConnect or wallet signing payload.

---

## 2. What Is Already Built & Live Today (`v1.1.1`)

Rather than proposing slideware, **Milestone 1 is already shipped, tested in CI, and live in production**:

- **Zero-Dependency `swap.coffee` + TokensDB Cross-Quote Engine (`src/swapCoffeeGuard.mjs`)**:
  - Queries live public `POST https://backend.swap.coffee/v1/route` and `GET https://tokens.swap.coffee/api/v3/jettons/{address}` alongside STON.fi / Omniston quotes via a polite, rate-limit-aware (`1 req/s` `HTTP 429` backoff + optional `X-Api-Key`), mockable adapter.
  - Traverses `swap.coffee` split/multi-hop `paths` DAGs with cycle detection and hard bounds (`<= 20` splits, `<= 8` hop cap, `<= 64` route nodes, `2MB` HTTP cap).
  - Evaluates cross-aggregator spread delta %, adverse price impact %, route hop/split complexity, max-slippage ceiling, TokensDB `trust_score`, and mint/admin/honeypot redlines into a deterministic **`ALLOW` / `CAUTION` / `BLOCK`** verdict + canonical **SHA-256 audit receipt**.
- **5-Tool Official MCP Server & CLI (`bin/mcp-server.mjs`)**:
  - Exposes `compare_ton_aggregators` alongside `ton_jetton_risk_audit`, `stonfi_pool_depth_scan`, `omniston_quote_guard`, and `ton_swap_redline_check` via zero-install stdio MCP (`npx -y github:xgbtxy/ton-omniston-ai-guard`) and CLI (`ton-omniston-ai-guard compare --from TON --to USDT --amount 100`).
  - Published on the **Official MCP Registry** (`io.github.xgbtxy/ton-omniston-ai-guard`) via GitHub OIDC (`publish-mcp.yml`) and indexed on **Glama**.
- **Live Interactive Browser Terminal (`docs/index.html`)**:
  - Hosted at `https://xgbtxy.github.io/ton-omniston-ai-guard/` with a dedicated **Cross-Aggregator Guard (`STON.fi` vs `swap.coffee`)** tab supporting one-click live browser quotes plus deterministic adversarial fixtures (`ALLOW`, `5.4% Spread Divergence BLOCK`, `3-Hop Split CAUTION`, `Unverified Mintable BLOCK`).
- **Proven Upstream Engineering Contributions to `swapcoffee`**:
  - [`swapcoffee/openclaw-ton-skill#28`](https://github.com/swapcoffee/openclaw-ton-skill/pull/28) — fixed live HTTP 400 caused by comma-joining repeated `--verification` query params on `tokens.swap.coffee/api/v3/jettons` (`71/71` pytest PASS).
  - [`swapcoffee/sdk#2`](https://github.com/swapcoffee/sdk/pull/2) — fixed `UnhandledPromiseRejection` and forever-hanging Promise in `waitForRouteResults` (`src/transactions.ts`) when a subsequent `getRouteResult` poll throws.
  - [`swapcoffee/documentation#13`](https://github.com/swapcoffee/documentation/pull/13) — repaired broken audit, staking, and MCP `tokens-api` documentation links.

---

## 3. Milestone Plan ($7,500 Total in TON / USDT)

### Milestone 1 — Cross-Aggregator Risk Engine & TokensDB Verification ($2,500 in TON/USDT)
**Status**: *Shipped & Verifiable Today (`v1.1.1`)*
- `src/swapCoffeeGuard.mjs`: Zero-dep Node 20 ESM cross-aggregator guard integrating `backend.swap.coffee/v1/route` + `tokens.swap.coffee/api/v3/jettons` with strict adversarial input bounds, intermediate hop token screening, polite `1 req/s` pacing, and canonical SHA-256 receipts (`ALLOW` / `CAUTION` / `BLOCK`).
- 5th MCP tool `compare_ton_aggregators` + CLI subcommand + `.mcpb` `v1.1.1` desktop bundle.
- Live Cross-Aggregator Guard comparison UI on GitHub Pages (bit-for-bit SHA-256 receipt parity with Node) + automated `node --test` (`46/46 PASS`) unit, adversarial bounds, and JSON-RPC test suite in GitHub Actions CI.
- **Verifiable Artifacts**: `https://github.com/xgbtxy/ton-omniston-ai-guard`, `https://xgbtxy.github.io/ton-omniston-ai-guard/`, and Official MCP Registry `io.github.xgbtxy/ton-omniston-ai-guard` (`v1.1.1`).

### Milestone 2 — Live Telegram Mini App Pre-Signature Guard Widget ($2,500 in TON/USDT · 3 Weeks)
- Build and open-source an embeddable **Telegram Mini App (TMA) + TonConnect Pre-Signature Guard Widget** (`packages/tma-guard-widget`) tailored for `swap.coffee` integrators.
- Intercept swap routes from `@swap-coffee/sdk` (`RoutingApi.buildRoute` & transaction builder payloads) before `tonConnectUI.sendTransaction(...)`, rendering a compact mobile sheet with:
  - Visual multi-hop / split-leg breakdown (`stonfi_v2`, `dedust`, etc.) and `recommended_gas` verification.
  - Live `tokens.swap.coffee` `trust_score`, `lp_locked_percent`, and `mintable` authority badges.
  - Hard `BLOCK` lock and explicit human-confirmation slider on `CAUTION` verdicts, with exportable SHA-256 audit receipts.
- Include an optional lightweight Cloudflare Worker / Node caching proxy supporting `X-Api-Key` for TMA builders exceeding public `1 req/s` IP rate limits.
- **Deliverables**: Open-source TMA widget package, live Telegram Mini App demo deployment, and end-to-end replay test suite.

### Milestone 3 — Open MCP Registry Ecosystem & Developer SDK Documentation ($2,500 in TON/USDT · 3 Weeks)
- Publish comprehensive developer recipes, TypeScript typings, and runnable starter agents (`examples/swap-coffee-mcp-agent`, `examples/tonconnect-guarded-router`) demonstrating safe AI-driven swap execution routed via `swap.coffee`.
- Add batch Jetton screening (`POST /api/v3/jettons/by-addresses`) and historical TokensDB `trust_score` / verification-change alerting to the daily GitHub Actions telemetry pipeline (`scripts/refresh-snapshot.mjs`).
- Maintain verified `io.github.xgbtxy/ton-omniston-ai-guard` `.mcpb` releases across the Official MCP Registry and community MCP directories, driving AI agent orderflow directly to `swap.coffee`'s routing engine.
- **Deliverables**: Developer SDK documentation site section, runnable AI agent templates, expanded `by-addresses` TokensDB telemetry pipeline, and final ecosystem adoption report.

---

## 4. Ecosystem Impact for swap.coffee

- **Brings AI Agent Orderflow to `swap.coffee` Safely**: Any MCP-compatible AI coding or trading agent can discover `compare_ton_aggregators` in the Official MCP Registry and immediately observe when `swap.coffee`'s multi-split routing outperforms single-DEX execution.
- **Showcases TokensDB v3 Security Data**: Elevates `tokens.swap.coffee` (`verification`, `trust_score`, `holders_count`, `tvl_usd`) into an enforceable pre-signature security standard for TON agents and wallets.
- **Zero-Dependency Public Good**: 100% MIT open source, zero supply-chain bloat, and proven execution with Milestone 1 already live.
