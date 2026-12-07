# TON Omniston AI Guard

Zero-dependency **Node 20 ESM** pre-signature risk guardrail, TON Jetton authority auditor, STON.fi liquidity depth scanner, and **Model Context Protocol (MCP)** server built for autonomous AI agents trading via **STON.fi DEX & Omniston SDK**.

- **Live Terminal**: [https://xgbtxy.github.io/ton-omniston-ai-guard/](https://xgbtxy.github.io/ton-omniston-ai-guard/)
- **Live Data Snapshot**: [docs/data/snapshot.json](https://xgbtxy.github.io/ton-omniston-ai-guard/data/snapshot.json) (refreshed daily at `06:15 UTC` via GitHub Actions)
- **Official MCP Registry**: [io.github.xgbtxy/ton-omniston-ai-guard](https://registry.modelcontextprotocol.io/v0.1/servers?search=ton-omniston-ai-guard) (`.mcpb` desktop bundle)
- **Grant Proposal**: [GRANT_PROPOSAL.md](./GRANT_PROPOSAL.md) (prepared for the STON.fi Grant Program)
- **License**: MIT

## Live Telemetry Coverage

| Metric | Live Verified Value |
|---|---|
| STON.fi DEX TVL / 24h Volume | `$17.18M` TVL · `$3.03M` 24h Vol (`39,003` trades / `10,196` wallets) |
| STON.fi API Universe | `51,366` pools · `41,681` assets · `50,876` market pairs |
| Tracked Top Pools | `120` pools (`$14.65M` TVL / `~85.3%` DEX TVL, `$2.96M` 24h Vol) |
| Audited Top TON Jettons | `45` assets (`29` on-chain TonAPI/TonCenter verified, `27` mintable) |
| Jetton Risk Distribution | `33 SAFE` · `7 WARN` · `5 BLOCK` |
| External Runtime Dependencies | `0` (pure Node.js >= 20 ESM) |
| Automated Test Suite | `22/22 PASS` (`node --test`, including MCP JSON-RPC stdio & 2MB OOM frame cap) |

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

### Exposed MCP Tools (4)

1. `ton_jetton_risk_audit` — Audits any TON Jetton by symbol or `EQ...` contract address for `mintable` flag, active admin authority, blacklist/deprecation status, holder concentration, and DEX vs. oracle price divergence.
2. `stonfi_pool_depth_scan` — Scans STON.fi pools by token or ranks top pools by TVL, 24h volume, or constant-product price impact (bps) for a target USD trade size.
3. `omniston_quote_guard` — Evaluates an `@ston-fi/omniston-sdk` RFQ `Quote` object (`bidAssetAddress`, `askAssetAddress`, `bidUnits`, `askUnits`, `protocolFeeUnits`, `referrerFeeUnits`, `quoteTimestamp`, `tradeStartDeadline`, `slippageBps`) and returns a deterministic `SAFE` / `WARN` / `BLOCK` verdict plus a canonical SHA-256 audit receipt.
4. `ton_swap_redline_check` — End-to-end pre-swap redline check (`offerToken`, `askToken`, `amountUsd`, `slippageBps`) combining live Jetton audits and STON.fi pool depth.

## Programmatic Usage (ESM)

```js
import { evaluateOmnistonQuote, auditJetton, analyzePoolDepth } from './src/guard.mjs';

const evaluation = evaluateOmnistonQuote(omnistonSdkQuote, {
  bidAsset,
  askAsset,
  pool,
});

if (!evaluation.allowSignature) {
  throw new Error(`Blocked by pre-signature guard: ${evaluation.reasons.join('; ')}`);
}
// evaluation.receipt.receiptHash -> deterministic 64-char SHA-256 audit receipt
```

## Architecture & Guardrail Redlines

- **Slippage Hard Ceiling**: `> 150 bps` -> `WARN`, `> 300 bps` -> `BLOCK`.
- **Route Spread vs. Reference Mid**: `> 80 bps` -> `WARN`, `> 250 bps` -> `BLOCK`.
- **Constant-Product Pool Depth**: `< $25k` TVL or `> 100 bps` impact -> `WARN`; `< $5k` TVL, `> 350 bps` impact, or `> 15%` of pool TVL -> `BLOCK`.
- **Jetton On-Chain Authority**: Blacklisted, deprecated, or unverified `mintable=true` with active admin -> `BLOCK` (canonical whitelisted issuers like Tether USDt / tsTON are explicitly distinguished).
- **Quote Freshness & Expiry**: Expired `tradeStartDeadline` or quote age `> 300s` -> `BLOCK`.
- **Hardened MCP Transport**: Supports both `Content-Length` framing and NDJSON JSON-RPC 2.0 with a strict `2MB` frame cap (`MAX_FRAME_BYTES`) against memory exhaustion.
- **Anti-Empty Snapshot Protection**: `scripts/refresh-snapshot.mjs` aborts and preserves the previous `docs/data/snapshot.json` if upstream APIs return degraded data (`< 30` pools or `< 15` Jettons).

## Local Development

```bash
npm run refresh   # Refresh live STON.fi + TonAPI/TonCenter snapshot
npm run check     # Run node --check across all modules
npm test          # Run all 22 unit + MCP stdio end-to-end tests
npm run mcp       # Start stdio MCP server
```
## Related Live AI Cost & x402 Tools

- **TokenRadar** — Free 12-model LLM cost calculator & 3s BSC self-service audit: https://xgbtxy.github.io/tokenradar/
- **cf-x402-mcp** — Pay-per-call ($0.01 Base USDC) live x402 MCP endpoint: https://cf-x402-mcp.yan8925298.workers.dev/.well-known/x402
