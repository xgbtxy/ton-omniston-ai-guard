# STON.fi Grant Program Proposal — TON Omniston AI Guard

- **Program**: [STON.fi DEX & Omniston SDK Grant Program](https://ston.fi/grant-program)
- **Project Name**: `TON Omniston AI Guard`
- **Repository (MIT Open Source)**: `https://github.com/xgbtxy/ton-omniston-ai-guard`
- **Live Interactive Terminal**: `https://xgbtxy.github.io/ton-omniston-ai-guard/`
- **Official MCP Registry (Verified Live)**: `https://registry.modelcontextprotocol.io/v0.1/servers?search=ton-omniston-ai-guard` (`io.github.xgbtxy/ton-omniston-ai-guard`, `.mcpb` bundle)
- **Total Grant Request**: **$8,500 USDT (on TON)** across 3 verifiable milestones
- **License & IP**: 100% MIT Open Source (team retains IP; public good for all STON.fi / Omniston integrators)

---

## 1. Problem Statement

Autonomous AI trading agents, Telegram bots, and MCP-enabled wallets are rapidly adopting **STON.fi** and **Omniston** for TON liquidity aggregation. However, LLMs and automated execution agents face three concrete failure modes when signing swaps on TON:

1. **Predatory or Stale RFQ Quotes**: Without deterministic pre-signature validation, agents can sign quotes with excessive route spread, expired `tradeStartDeadline`, or uncapped slippage tolerance.
2. **Thin-Pool Price Impact**: Routing moderate-to-large trades into shallow STON.fi pools can incur severe constant-product price impact (`> 350 bps`) or consume `> 15%` of pool TVL.
3. **Unverified Mintable Jettons**: On TON, Jetton contracts may retain active `mintable=true` admin keys or taxable transfer mechanics. In our live audit of the top 45 STON.fi Jettons, **27 assets are mintable** and **5 trigger hard BLOCK redlines** (with 7 additional WARN flags).

## 2. Solution (Already Shipped & Live in Production)

**TON Omniston AI Guard** is a zero-dependency Node 20 ESM pre-signature risk engine, live STON.fi observability terminal, and 4-tool **Model Context Protocol (MCP)** server (`npx -y github:xgbtxy/ton-omniston-ai-guard`).

What is already live and verified today:
- **Live STON.fi + TON On-Chain Pipeline (`scripts/refresh-snapshot.mjs` -> `docs/data/snapshot.json`)**: Indexes `120` top STON.fi pools (`$14.65M` TVL / `~85.3%` of STON.fi's `$17.18M` DEX TVL and `$2.96M` / `~97.7%` of `$3.03M` 24h volume, reproducible on demand via `npm run refresh`) and audits `45` top TON Jettons (`29` verified directly on-chain via TonAPI v2 / TonCenter v3).
- **Omniston SDK Quote Guard (`src/guard.mjs`)**: Directly accepts `@ston-fi/omniston-sdk` `Quote` fields and computes deterministic `SAFE` / `WARN` / `BLOCK` verdicts plus a canonical **SHA-256 audit receipt** before transaction signing.
- **Zero-Dependency 4-Tool MCP Server (`bin/mcp-server.mjs`)**: Exposes `ton_jetton_risk_audit`, `stonfi_pool_depth_scan`, `omniston_quote_guard`, and `ton_swap_redline_check` over strict JSON-RPC 2.0 with a `2MB` OOM frame cap.
- **Interactive Dark Terminal (`docs/index.html`)**: Live GitHub Pages deployment with interactive Omniston RFQ quote simulator, Jetton risk filter table, STON.fi pool depth leaderboard, CSV/JSON exports, shareable URL presets, and automated daily GitHub Actions snapshot refresh (`06:15 UTC`) with anti-empty-snapshot protection.
- **Automated Verification**: `22/22` unit & MCP end-to-end tests passing in CI (`node --test`).

---

## 3. Milestone Breakdown ($8,500 USDT Total)

### Milestone 1 — Core Guard Engine, Live Terminal & Zero-Dep MCP Server ($2,500 USDT)
**Status**: *Shipped & Verifiable Today (Pre-Grant Proof of Execution)*
- Zero-dependency ESM Omniston RFQ pre-signature guard (`src/guard.mjs`) with deterministic SHA-256 receipts.
- Live STON.fi REST v1 + TonAPI v2 / TonCenter v3 snapshot pipeline (`120` pools, `45` Jettons, daily automated GitHub Actions refresh).
- 4-tool stdio MCP server (`npx -y github:xgbtxy/ton-omniston-ai-guard`) + `server.json` MCP manifest.
- Public GitHub Pages interactive terminal + `22/22` green CI tests.
- **Deliverables**: Public repo, live Pages URL, green CI run, `snapshot.json`.

### Milestone 2 — Live `@ston-fi/omniston-sdk` WebSocket RFQ Interceptor & Middleware ($3,000 USDT · 3 Weeks)
- Publish an official drop-in TypeScript/ESM wrapper (`@ton-omniston-ai-guard/sdk-middleware`) that hooks directly into `@ston-fi/omniston-sdk` live WebSocket RFQ streams (`requestForQuote` -> `guardQuote` -> `buildTransfer`).
- Real-time multi-resolver quote comparison (scoring competing Omniston resolvers by effective execution bps, gas budget, and historical fill reliability).
- Live `/v1/swap/simulate` cross-check against STON.fi v1/v2 routers to detect quote-vs-AMM divergence in real time.
- Expand automated test suite to `>= 50` tests including mocked WebSocket RFQ stream replay fixtures and policy presets (`conservative`, `balanced`, `institutional`).
- **Deliverables**: Published npm package, runnable Omniston WebSocket RFQ guard example, live resolver spread benchmark panel on GitHub Pages.

### Milestone 3 — AI Agent Ecosystem Distribution & Continuous Risk Telemetry ($3,000 USDT · 3 Weeks)
- Submit and register `ton-omniston-ai-guard` across major MCP directories (Official MCP Registry, Smithery, Glama, Awesome Web3 MCP) to drive direct developer and AI agent adoption of STON.fi & Omniston.
- Add live Telegram Bot / Mini App integration template showing how TON AI agents enforce pre-signature redlines before presenting TonConnect signing payloads.
- Expand daily Jetton audit coverage from top `45` to top `250` active STON.fi Jettons with historical risk-change diffs (e.g., alerting when an admin address changes or pool TVL drops > 40% in 24h).
- **Deliverables**: Registry listings, open-source TonConnect + Omniston AI Agent starter template, 250-Jetton historical risk diff feed, final grant impact report.

---

## 4. Why This Benefits STON.fi & Omniston

- **Drives Safe AI Agent Volume to Omniston**: AI agent developers can plug in a single `npx` MCP server or SDK middleware and immediately route swaps through STON.fi/Omniston with institutional-grade pre-signature safety.
- **Zero-Friction Open Public Good**: MIT licensed, zero external dependencies, zero API keys required for default operation, and live on GitHub Pages today.
- **Verifiable Execution**: Rather than pitching slides, Milestone 1 is already built, tested (`22/22 PASS`), and serving live STON.fi data.
