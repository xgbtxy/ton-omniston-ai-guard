# TON Omniston AI Guard

[![ton-omniston-ai-guard MCP server](https://glama.ai/mcp/servers/xgbtxy/ton-omniston-ai-guard/badges/score.svg)](https://glama.ai/mcp/servers/xgbtxy/ton-omniston-ai-guard)

Zero-dependency **Node 20 ESM** pre-signature risk guardrail, **STON.fi Omniston vs. swap.coffee** cross-aggregator quote verifier, TON Jetton authority auditor, STON.fi liquidity depth scanner, and **Model Context Protocol (MCP)** server (`v1.1.1`) built for autonomous AI agents trading on TON.

- **Live Terminal**: [https://xgbtxy.github.io/ton-omniston-ai-guard/](https://xgbtxy.github.io/ton-omniston-ai-guard/)
- **Live Data Snapshot**: [docs/data/snapshot.json](https://xgbtxy.github.io/ton-omniston-ai-guard/data/snapshot.json) (refreshed daily at `06:15 UTC` via GitHub Actions)
- **Official MCP Registry**: [io.github.xgbtxy/ton-omniston-ai-guard](https://registry.modelcontextprotocol.io/v0.1/servers?search=ton-omniston-ai-guard) (`v1.1.1` `.mcpb` desktop bundle)
- **Glama MCP Directory**: [xgbtxy/ton-omniston-ai-guard](https://glama.ai/mcp/servers/xgbtxy/ton-omniston-ai-guard)
- **Grant Proposals**: [GRANT_PROPOSAL.md](./GRANT_PROPOSAL.md) (STON.fi) · [SWAP_COFFEE_GRANT_PROPOSAL.md](./SWAP_COFFEE_GRANT_PROPOSAL.md) (swap.coffee)
- **License**: MIT

## Live Telemetry Coverage

| Metric | Live Verified Value |
|---|---|
| STON.fi DEX TVL / 24h Volume | `$17.24M` TVL · `$2.96M` 24h Vol (`38,386` trades / `10,282` wallets) |
| STON.fi API Universe | `51,366` pools · `41,681` assets · `50,876` market pairs |
| Tracked Top Pools | `120` pools (`$14.70M` TVL / `~85.3%` DEX TVL, `$2.90M` 24h Vol) |
| Audited Top TON Jettons | `45` assets (`45/45` on-chain verified via native + TonAPI v2, `43` mintable, `0` unverified mint state) |
| Jetton Risk Distribution | `26 SAFE` · `14 WARN` · `5 BLOCK` |
| External Runtime Dependencies | `0` (pure Node.js >= 20 ESM) |
| Automated Test Suite | `46/46 PASS` (`node --test`: `30` Omniston/Jetton/MCP/receipt-parity + `16` cross-aggregator & adversarial tests) |

## Quick Start: Run as an MCP Server (Zero Install)

Add to Claude Desktop, Cursor, Windsurf, or any MCP-compatible AI agent client:

```json
{
  "mcpServers": {
    "ton-omniston-ai-guard": {
      "command": "npx",
      "args": ["-y", "github:xgbtxy/ton-omniston-ai-guard"]
    }
  }
}
```

### Exposed MCP Tools (5)

1. `ton_jetton_risk_audit` — Audits any TON Jetton by symbol or `EQ...` contract address for `mintable` flag, active admin authority, blacklist/deprecation status, holder concentration, and DEX vs. oracle price divergence.
2. `stonfi_pool_depth_scan` — Scans STON.fi pools by token or ranks top pools by TVL, 24h volume, or constant-product price impact (bps) for a target USD trade size.
3. `omniston_quote_guard` — Evaluates an `@ston-fi/omniston-sdk` (`v1beta8` & legacy) RFQ `Quote` object (`bidAssetAddress`, `askAssetAddress`, `bidUnits`, `askUnits`, `protocolFeeUnits`, `integratorFeeUnits`, `integratorFeePips`, `referrerFeeUnits`, `quoteTimestamp`, `tradeStartDeadline`, `slippageBps`) with fail-closed unknown-Jetton protection, automatic live TonAPI v2 lookup for off-snapshot assets, cross-decimal fee verification, and deterministic `SAFE` / `WARN` / `BLOCK` + canonical SHA-256 audit receipt.
4. `ton_swap_redline_check` — End-to-end pre-swap redline check (`offerToken`, `askToken`, `amountUsd`, `slippageBps`) combining live Jetton audits and STON.fi pool depth.
5. `compare_ton_aggregators` — Cross-compares a candidate TON Jetton swap across **STON.fi Omniston / Router** and **swap.coffee Aggregator + TokensDB v3** (`backend.swap.coffee/v1/route` + `tokens.swap.coffee/api/v3/jettons/{address}`), checking route hops/splits, price impact %, spread delta %, TokensDB `trust_score`, mint/admin/honeypot redlines, and max-slippage ceiling with a deterministic `ALLOW` / `CAUTION` / `BLOCK` verdict + canonical SHA-256 audit receipt.

## CLI & Programmatic Usage (ESM)

```bash
# Live cross-aggregator quote verification (STON.fi vs swap.coffee + TokensDB v3)
npx -y github:xgbtxy/ton-omniston-ai-guard compare --from TON --to USDT --amount 100 --slippage-bps 100
```

```js
import { evaluateOmnistonQuote } from './src/guard.mjs';
import { compareTonAggregators } from './src/swapCoffeeGuard.mjs';

const crossCheck = await compareTonAggregators({
  inputToken: 'TON',
  outputToken: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
  inputAmount: 100,
  slippageBps: 100,
});

if (!crossCheck.allowSignature) {
  throw new Error(`Blocked (${crossCheck.verdict}): ${crossCheck.reasons.join('; ')}`);
}
// crossCheck.receipt.receiptHash -> deterministic 64-char SHA-256 audit receipt
```

## Architecture & Guardrail Redlines

- **Slippage Hard Ceiling**: `> 150 bps` -> `WARN`, `> 300 bps` -> `BLOCK`.
- **Route Spread vs. Reference Mid**: `> 80 bps` -> `WARN`, `> 250 bps` -> `BLOCK`.
- **Constant-Product Pool Depth**: `< $25k` TVL or `> 100 bps` impact -> `WARN`; `< $5k` TVL, `> 350 bps` impact, or `> 15%` of pool TVL -> `BLOCK`.
- **Fail-Closed Unknown Asset & Missing Price Guard**: Any off-snapshot Jetton whose on-chain metadata cannot be verified fails closed (`ASK_JETTON_RISK` / `BID_JETTON_RISK`: `BLOCK`, `allowSignature: false`); missing reference USD prices or direct pool depth trigger explicit `WARN` (`allowSignature: false`) rather than silently passing.
- **Cross-Decimal Fee & Omniston `v1beta8` Support**: Denominates `protocolFeeUnits`, `integratorFeeUnits` (plus `integratorFeePips`, `1 pip = 0.01 bps`), and legacy `referrerFeeUnits` against their matching bid/ask leg to eliminate 6-vs-9 decimal fee inversion (`> 150 bps` -> `WARN`, `> 400 bps` -> `BLOCK`).
- **Jetton On-Chain Authority**: Blacklisted, deprecated, or unverified `mintable=true` with active admin -> `BLOCK`; missing/unverified mint authority (`mintable=null`) -> `UNKNOWN_MINT_AUTHORITY` (`WARN`, rendered as `unknown (unverified)`, never `"fixed"`). Canonical whitelisted issuers (Tether USDt, Tonstakers tsTON, Ethena USDe/tsUSDe, Tether Gold XAUt0, Bemo stGRAM) are verified against mainnet addresses.
- **Unified Canonical SHA-256 Receipts**: Both `src/guard.mjs` and the `docs/index.html` terminal serialize `ton-omniston-ai-guard/receipt/v1` via identical deterministic key-sorted `stableStringify` so browser and Node SHA-256 hashes match bit-for-bit.
- **Quote Freshness & Expiry**: Expired `tradeStartDeadline` or quote age `> 300s` -> `BLOCK`.
- **Hardened MCP Transport**: Supports both `Content-Length` framing and NDJSON JSON-RPC 2.0 with a strict `2MB` frame cap (`MAX_FRAME_BYTES`) against memory exhaustion.
- **Anti-Empty Snapshot Protection**: `scripts/refresh-snapshot.mjs` aborts and preserves the previous `docs/data/snapshot.json` if upstream APIs return degraded data (`< 30` pools or `< 15` Jettons).

## Local Development

```bash
npm run refresh   # Refresh live STON.fi + TonAPI/TonCenter snapshot
npm run check     # Run node --check across all modules
npm test          # Run all 46 unit + MCP stdio end-to-end tests
npm run mcp       # Start stdio MCP server
```
## Related Live AI Cost & x402 Tools

- **TokenRadar** — Free 12-model LLM cost calculator & 3s BSC self-service audit: https://xgbtxy.github.io/tokenradar/
- **cf-x402-mcp** — Pay-per-call ($0.01 Base USDC) live x402 MCP endpoint: https://cf-x402-mcp.yan8925298.workers.dev/.well-known/x402
