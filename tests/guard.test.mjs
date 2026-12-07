import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import {
  CANONICAL_MINTABLE_ALLOWLIST,
  NATIVE_TON_ADDRESS,
  analyzePoolDepth,
  auditJetton,
  checkSwapRedlines,
  computeReceiptHash,
  evaluateOmnistonQuote,
  findAssetInSnapshot,
} from '../src/guard.mjs';
import { MAX_FRAME_BYTES, TOOLS, handleJsonRpcMessage } from '../bin/mcp-server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const SNAPSHOT = JSON.parse(readFileSync(resolve(ROOT, 'docs', 'data', 'snapshot.json'), 'utf8'));

// 1. Syntax checks across all .mjs files
test('node --check passes on all source, script, bin, and test modules', () => {
  const files = [
    'src/guard.mjs',
    'src/swapCoffeeGuard.mjs',
    'scripts/refresh-snapshot.mjs',
    'bin/mcp-server.mjs',
    'tests/guard.test.mjs',
    'tests/swapCoffeeGuard.test.mjs',
  ];
  for (const rel of files) {
    execFileSync(process.execPath, ['--check', resolve(ROOT, rel)], { stdio: 'pipe' });
  }
});

// 2. server.json schema & <= 100 char description
test('server.json has valid metadata and description <= 100 chars', () => {
  const srv = JSON.parse(readFileSync(resolve(ROOT, 'server.json'), 'utf8'));
  assert.equal(srv.name, 'io.github.xgbtxy/ton-omniston-ai-guard');
  assert.ok(typeof srv.description === 'string' && srv.description.length > 10 && srv.description.length <= 100);
  assert.equal(srv.packages[0].transport.type, 'stdio');
});

// 3. Live snapshot integrity
test('docs/data/snapshot.json contains real non-empty STON.fi pools and TON Jettons', () => {
  assert.equal(SNAPSHOT.schema, 'ton-omniston-ai-guard/snapshot/v1');
  assert.ok(SNAPSHOT.pools.length >= 30, `expected >= 30 pools, got ${SNAPSHOT.pools.length}`);
  assert.ok(SNAPSHOT.jettons.length >= 15, `expected >= 15 jettons, got ${SNAPSHOT.jettons.length}`);
  assert.ok(SNAPSHOT.dexStats.dexTvlUsd > 100000, 'DEX TVL should be > $100k');
  assert.ok(SNAPSHOT.summary.onchainVerifiedJettons >= 10, 'on-chain verified jettons should be >= 10');
});

// 4. auditJetton: native TON is SAFE with score 0
test('auditJetton classifies native TON as SAFE with score 0', () => {
  const res = auditJetton({ contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton' });
  assert.equal(res.verdict, 'SAFE');
  assert.equal(res.riskScore, 0);
  assert.ok(res.flags.includes('NATIVE_TON'));
});

// 5. auditJetton: canonical USDT mintable is SAFE (whitelisted canonical issuer)
test('auditJetton allows canonical whitelisted Tether USDt despite mintable=true', () => {
  const res = auditJetton({
    contract_address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    symbol: 'USD₮',
    mintable: true,
    admin_address: '0:6440fe3c69410383963945173c4b11479bf0b9b4d7090e58777bda581c2f9998',
    verification: 'whitelist',
    holders_count: 3000000,
    dex_price_usd: 1.0,
    third_party_price_usd: 1.0,
  });
  assert.equal(res.verdict, 'SAFE');
  assert.ok(res.flags.includes('CANONICAL_MINTABLE_ISSUER'));
});

// 6. auditJetton: unverified mintable with active admin -> BLOCK
test('auditJetton blocks unverified mintable Jetton with active admin', () => {
  const res = auditJetton({
    contract_address: 'EQFakeMintableToken12345678901234567890123456789012',
    symbol: 'RUG',
    mintable: true,
    admin_address: '0:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
    verification: 'none',
    holders_count: 150,
  });
  assert.equal(res.verdict, 'BLOCK');
  assert.ok(res.flags.includes('UNVERIFIED_MINTABLE_ADMIN'));
  assert.ok(res.redlines.length > 0);
});

// 7. auditJetton: blacklisted token -> BLOCK with CRITICAL tier
test('auditJetton blocks blacklisted Jetton as CRITICAL', () => {
  const res = auditJetton({
    contract_address: 'EQScam123',
    symbol: 'SCAM',
    blacklisted: true,
    verification: 'blacklist',
  });
  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.riskTier, 'CRITICAL');
  assert.ok(res.flags.includes('BLACKLISTED'));
});

// 8. auditJetton: taxable + price divergence -> WARN
test('auditJetton warns on taxable token with oracle price divergence', () => {
  const res = auditJetton({
    contract_address: 'EQTaxableToken',
    symbol: 'TAX',
    taxable: true,
    verification: 'whitelist',
    mintable: false,
    holders_count: 1500,
    dex_price_usd: 1.08,
    third_party_price_usd: 1.0,
  });
  assert.equal(res.verdict, 'WARN');
  assert.ok(res.flags.includes('TAXABLE_TRANSFER'));
  assert.ok(res.flags.includes('ORACLE_PRICE_DIVERGENCE'));
});

// 9. auditJetton: missing asset -> BLOCK
test('auditJetton blocks missing/null asset metadata', () => {
  const res = auditJetton(null);
  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.riskScore, 100);
});

// 10. analyzePoolDepth: deep pool $1k trade -> SAFE
test('analyzePoolDepth returns SAFE and low impact for deep STON.fi pool', () => {
  const res = analyzePoolDepth({
    address: 'EQDeepPool',
    tvl_usd: 5_000_000,
    volume_24h_usd: 1_200_000,
    lp_fee: 20,
    protocol_fee: 10,
  }, 5000);
  assert.equal(res.verdict, 'SAFE');
  assert.ok(res.estimatedImpactBps < 25);
  assert.equal(res.feeBps, 30);
});

// 11. analyzePoolDepth: thin pool + large trade -> BLOCK
test('analyzePoolDepth blocks whale trade in thin pool', () => {
  const res = analyzePoolDepth({
    address: 'EQThinPool',
    tvl_usd: 4000,
    volume_24h_usd: 200,
    lp_fee: 20,
    protocol_fee: 10,
  }, 1500);
  assert.equal(res.verdict, 'BLOCK');
  assert.ok(res.flags.includes('ULTRA_THIN_POOL'));
  assert.ok(res.flags.includes('SEVERE_PRICE_IMPACT'));
});

// 12. analyzePoolDepth: zero TVL or deprecated -> BLOCK
test('analyzePoolDepth blocks deprecated or zero-TVL pool', () => {
  const res = analyzePoolDepth({ address: 'EQDead', tvl_usd: 0, deprecated: true }, 100);
  assert.equal(res.verdict, 'BLOCK');
  assert.ok(res.flags.includes('ZERO_TVL'));
  assert.ok(res.flags.includes('POOL_DEPRECATED'));
});

// 13. evaluateOmnistonQuote: clean quote -> SAFE + deterministic SHA-256 receipt
test('evaluateOmnistonQuote approves clean Omniston RFQ quote with deterministic receiptHash', () => {
  const nowSec = 1765000000;
  const quote = {
    quoteId: 'q-clean-001',
    resolverName: 'STON.fi Resolver',
    bidAssetAddress: { blockchain: 607, address: NATIVE_TON_ADDRESS },
    askAssetAddress: { blockchain: 607, address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs' },
    bidUnits: '100000000000', // 100 TON
    askUnits: '500000000',    // 500 USDT
    protocolFeeUnits: '500000', // 0.1%
    referrerFeeUnits: '0',
    quoteTimestamp: nowSec - 10,
    tradeStartDeadline: nowSec + 120,
    slippageBps: 50,
  };
  const ctx = {
    nowSec,
    bidAsset: { contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton', decimals: 9, dex_price_usd: 5.0 },
    askAsset: { contract_address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs', symbol: 'USD₮', decimals: 6, dex_price_usd: 1.0, verification: 'whitelist', mintable: true, admin_address: '0:abc', holders_count: 3000000 },
    pool: { address: 'EQPool1', tvl_usd: 4_000_000, volume_24h_usd: 900_000, lp_fee: 20, protocol_fee: 10 },
  };
  const r1 = evaluateOmnistonQuote(quote, ctx);
  const r2 = evaluateOmnistonQuote(quote, ctx);
  assert.equal(r1.verdict, 'SAFE');
  assert.equal(r1.allowSignature, true);
  assert.equal(r1.receipt.receiptHash.length, 64);
  assert.equal(r1.receipt.receiptHash, r2.receipt.receiptHash);
});

// 14. evaluateOmnistonQuote: excessive slippage -> BLOCK
test('evaluateOmnistonQuote blocks slippage above hard ceiling', () => {
  const nowSec = 1765000000;
  const res = evaluateOmnistonQuote({
    quoteId: 'q-slip',
    bidAssetAddress: { blockchain: 607, address: NATIVE_TON_ADDRESS },
    askAssetAddress: { blockchain: 607, address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs' },
    bidHuman: 10,
    askHuman: 50,
    bidPriceUsd: 5,
    askPriceUsd: 1,
    slippageBps: 450,
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
  }, { nowSec });
  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.allowSignature, false);
  assert.ok(res.checks.some((c) => c.id === 'SLIPPAGE_CAP' && c.status === 'BLOCK'));
});

// 15. evaluateOmnistonQuote: expired tradeStartDeadline -> BLOCK
test('evaluateOmnistonQuote blocks expired tradeStartDeadline', () => {
  const nowSec = 1765000000;
  const res = evaluateOmnistonQuote({
    quoteId: 'q-exp',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    bidHuman: 10,
    askHuman: 50,
    bidPriceUsd: 5,
    askPriceUsd: 1,
    slippageBps: 50,
    quoteTimestamp: nowSec - 200,
    tradeStartDeadline: nowSec - 10,
  }, { nowSec });
  assert.equal(res.verdict, 'BLOCK');
  assert.ok(res.checks.some((c) => c.id === 'QUOTE_DEADLINE' && c.status === 'BLOCK'));
});

// 16. evaluateOmnistonQuote: excessive route spread -> BLOCK
test('evaluateOmnistonQuote blocks predatory route spread vs mid-price', () => {
  const nowSec = 1765000000;
  const res = evaluateOmnistonQuote({
    quoteId: 'q-spread',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    bidHuman: 100,
    askHuman: 450, // 10% worse than $500 mid
    bidPriceUsd: 5,
    askPriceUsd: 1,
    slippageBps: 50,
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
  }, { nowSec });
  assert.equal(res.verdict, 'BLOCK');
  assert.ok(res.metrics.routeSpreadBps >= 990);
});

// 17. checkSwapRedlines against live snapshot TON -> USDT
test('checkSwapRedlines evaluates live TON -> USDT pair from snapshot', () => {
  const res = checkSwapRedlines({ offerToken: 'TON', askToken: 'USDT', amountUsd: 1000, slippageBps: 80 }, SNAPSHOT);
  assert.ok(['SAFE', 'WARN'].includes(res.verdict), `unexpected verdict: ${res.verdict}`);
  assert.ok(res.receipt && res.receipt.receiptHash.length === 64);
  assert.ok(findAssetInSnapshot(SNAPSHOT, 'USDT'));
});

// 18. computeReceiptHash is key-order independent
test('computeReceiptHash produces identical SHA-256 regardless of object key order', () => {
  const h1 = computeReceiptHash({ b: 2, a: 1, nested: { y: true, x: false } });
  const h2 = computeReceiptHash({ nested: { x: false, y: true }, a: 1, b: 2 });
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);
});

// 19. MCP JSON-RPC direct handler: initialize & tools/list returns core tools
test('MCP server initialize and tools/list expose all required guard tools', async () => {
  const initResp = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initResp.result.serverInfo.name, 'ton-omniston-ai-guard');

  const listResp = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  assert.ok(listResp.result.tools.length >= 4, `expected >= 4 tools, got ${listResp.result.tools.length}`);
  const names = listResp.result.tools.map((t) => t.name);
  for (const required of [
    'ton_jetton_risk_audit',
    'stonfi_pool_depth_scan',
    'omniston_quote_guard',
    'ton_swap_redline_check',
  ]) {
    assert.ok(names.includes(required), `missing required tool: ${required}`);
  }
  assert.equal(TOOLS.length, listResp.result.tools.length);
});

// 20. MCP tools/call works for all 4 tools
test('MCP server executes all 4 tools end-to-end against live snapshot', async () => {
  const calls = [
    { name: 'ton_jetton_risk_audit', arguments: { token: 'USDT' } },
    { name: 'stonfi_pool_depth_scan', arguments: { token: 'TON', tradeUsd: 5000, limit: 3 } },
    {
      name: 'omniston_quote_guard',
      arguments: {
        quote: {
          quoteId: 'mcp-test-1',
          bidAssetAddress: { blockchain: 607, address: NATIVE_TON_ADDRESS },
          askAssetAddress: { blockchain: 607, address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs' },
          bidHuman: 50,
          askHuman: 249,
          bidPriceUsd: 5,
          askPriceUsd: 1,
          slippageBps: 50,
        },
      },
    },
    { name: 'ton_swap_redline_check', arguments: { offerToken: 'TON', askToken: 'USDT', amountUsd: 1000, slippageBps: 80 } },
  ];

  for (let i = 0; i < calls.length; i++) {
    const resp = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 10 + i, method: 'tools/call', params: calls[i] });
    assert.equal(resp.result.isError, false, `tool ${calls[i].name} returned error`);
    const payload = JSON.parse(resp.result.content[0].text);
    assert.ok(payload && typeof payload === 'object');
  }
});

// 21. MCP stdio subprocess end-to-end (ndjson + Content-Length + unknown tool)
test('MCP stdio subprocess handles JSON-RPC over stdin/stdout cleanly', async () => {
  const proc = spawn(process.execPath, [resolve(ROOT, 'bin', 'mcp-server.mjs')], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = [];
  let outBuf = '';
  proc.stdout.on('data', (chunk) => {
    outBuf += chunk.toString('utf8');
    const lines = outBuf.split('\n');
    outBuf = lines.pop() || '';
    for (const line of lines) {
      if (line.trim()) responses.push(JSON.parse(line));
    }
  });

  proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
  proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'unknown_tool', arguments: {} } }) + '\n');
  proc.stdin.end();

  await new Promise((res) => proc.on('close', res));
  assert.equal(responses.length, 2);
  assert.equal(responses[0].result.serverInfo.name, 'ton-omniston-ai-guard');
  assert.equal(responses[1].result.isError, true);
});

// 22. MCP stdio enforces 2MB hard OOM frame cap
test('MCP stdio rejects frames exceeding 2MB OOM limit without crashing', async () => {
  assert.equal(MAX_FRAME_BYTES, 2 * 1024 * 1024);
  const proc = spawn(process.execPath, [resolve(ROOT, 'bin', 'mcp-server.mjs')], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let stdout = '';
  proc.stdout.on('data', (c) => { stdout += c.toString('utf8'); });

  const oversizedHeader = `Content-Length: ${MAX_FRAME_BYTES + 1024}\r\n\r\n{}`;
  proc.stdin.write(oversizedHeader);
  proc.stdin.end();

  await new Promise((res) => proc.on('close', res));
  assert.ok(stdout.includes('-32000'), `expected -32000 OOM error, got: ${stdout}`);
});

// 23. Canonical allowlist uses real mainnet Ethena USDe & tsUSDe addresses (no hallucinated address)
test('CANONICAL_MINTABLE_ALLOWLIST recognizes real mainnet USDe and tsUSDe as SAFE', () => {
  const realUsde = 'EQAIb6KmdfdDR7CN1GBqVJuP25iCnLKCvBlJ07Evuu2dzP5f';
  const realTsUsde = 'EQDQ5UUyPHrLcQJlPAczd_fjxn8SLrlNQwolBznxCdSlfQwr';
  const hallucinatedUsde = 'EQAIb6Kmdfd5yc0r0fA1r1wK1h0T_t-i7-K0Z5d-3-yA02-S';

  assert.equal(CANONICAL_MINTABLE_ALLOWLIST.has(hallucinatedUsde), false);
  assert.equal(CANONICAL_MINTABLE_ALLOWLIST.has(realUsde), true);
  assert.equal(CANONICAL_MINTABLE_ALLOWLIST.has(realTsUsde), true);

  const usdeAudit = auditJetton({
    contract_address: realUsde,
    symbol: 'USDe',
    community: true,
    verification: 'whitelist',
    mintable: true,
    admin_address: '0:ab8feb26323e8940202f6fe04fc2531aef520003ba4adca35a15c54e75e602ea',
    holders_count: 5183,
  });
  assert.equal(usdeAudit.verdict, 'SAFE');
  assert.ok(usdeAudit.flags.includes('CANONICAL_MINTABLE_ISSUER'));
  assert.equal(usdeAudit.flags.includes('UNVERIFIED_COMMUNITY_TOKEN'), false);

  const tsUsdeAudit = auditJetton({
    contract_address: realTsUsde,
    symbol: 'tsUSDe',
    community: true,
    verification: 'whitelist',
    mintable: true,
    admin_address: '0:1f6277c3ca382dc81b90c8a29d4656d6416b79680ba1188bc64027e434f27bfc',
    holders_count: 3142,
  });
  assert.equal(tsUsdeAudit.verdict, 'SAFE');
  assert.ok(tsUsdeAudit.flags.includes('CANONICAL_MINTABLE_ISSUER'));
});

// 24. auditJetton flags mintable=null as UNKNOWN_MINT_AUTHORITY instead of coercing to false
test('auditJetton does not coerce mintable=null to fixed supply and flags UNKNOWN_MINT_AUTHORITY', () => {
  const res = auditJetton({
    contract_address: 'EQUnverifiedMintNull1111111111111111111111111111',
    symbol: 'MYST',
    community: true,
    verification: 'unknown',
    mintable: null,
    admin_address: null,
    holders_count: null,
  });
  assert.equal(res.mintable, null);
  assert.ok(res.flags.includes('UNKNOWN_MINT_AUTHORITY'));
  assert.equal(res.verdict, 'WARN');
  assert.ok(res.riskScore >= 25);
});

// 25. Fail-closed evaluateOmnistonQuote blocks unknown/off-snapshot Jetton & warns on missing price/pool
test('evaluateOmnistonQuote fails closed (BLOCK) on unknown off-snapshot ask Jetton', () => {
  const nowSec = 1796600000;
  const res = evaluateOmnistonQuote({
    quoteId: 'scam-rfq-direct',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: 'EQFakeRugPullJettonNotInSnapshot11111111111111111',
    bidUnits: '100000000000',
    askUnits: '1',
    slippageBps: 100,
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
  }, { nowSec });

  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.allowSignature, false);
  assert.ok(res.checks.some((c) => c.id === 'ASK_JETTON_RISK' && c.status === 'BLOCK'));
  assert.ok(res.checks.some((c) => c.id === 'ROUTE_SPREAD' && c.status === 'WARN'));
  assert.ok(res.checks.some((c) => c.id === 'POOL_DEPTH_IMPACT' && c.status === 'WARN'));
  assert.equal(res.metrics.routeSpreadBps, null);
});

// 26. Fail-closed MCP omniston_quote_guard blocks unknown off-snapshot Jetton (fresh timestamp)
test('MCP omniston_quote_guard fails closed (BLOCK) for unknown Jetton with 99.999% loss', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const resp = await handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 99,
    method: 'tools/call',
    params: {
      name: 'omniston_quote_guard',
      arguments: {
        liveLookup: false,
        quote: {
          quoteId: 'scam-rfq-mcp',
          bidAssetAddress: NATIVE_TON_ADDRESS,
          askAssetAddress: 'EQFakeRugPullJettonNotInSnapshot11111111111111111',
          bidUnits: '100000000000',
          askUnits: '1',
          slippageBps: 100,
          quoteTimestamp: nowSec - 5,
          tradeStartDeadline: nowSec + 60,
        },
      },
    },
  });
  assert.equal(resp.result.isError, false);
  const payload = JSON.parse(resp.result.content[0].text);
  assert.equal(payload.result.verdict, 'BLOCK');
  assert.equal(payload.result.allowSignature, false);
  assert.ok(payload.result.checks.some((c) => c.id === 'ASK_JETTON_RISK' && c.status === 'BLOCK'));
});

// 27. Cross-decimal predatory 50% USDT->TON referrer/integrator fee is BLOCKED at 5000 bps
test('evaluateOmnistonQuote blocks predatory 50% bid-denominated fee on 6-dec USDT -> 9-dec TON', () => {
  const nowSec = 1796600000;
  const usdtAddr = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
  const ctx = {
    nowSec,
    bidAsset: { contract_address: usdtAddr, symbol: 'USD₮', decimals: 6, dex_price_usd: 1.0, verification: 'whitelist', mintable: true, admin_address: '0:abc', holders_count: 3000000 },
    askAsset: { contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton', decimals: 9, dex_price_usd: 1.56 },
    pool: { address: 'EQPoolTonUsdt', tvl_usd: 4_000_000, volume_24h_usd: 900_000, lp_fee: 20, protocol_fee: 10 },
  };
  const askTonUnits = String(Math.round((500 / 1.56) * 1e9));

  // Legacy referrerFeeUnits / referrerFeeAsset
  const rLegacy = evaluateOmnistonQuote({
    quoteId: 'pred-50pct-legacy',
    bidAssetAddress: usdtAddr,
    askAssetAddress: NATIVE_TON_ADDRESS,
    bidUnits: '500000000',
    askUnits: askTonUnits,
    referrerFeeAsset: usdtAddr,
    referrerFeeUnits: '250000000',
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(rLegacy.verdict, 'BLOCK');
  assert.equal(rLegacy.allowSignature, false);
  assert.equal(rLegacy.metrics.totalFeeBps, 5000);
  assert.ok(rLegacy.checks.some((c) => c.id === 'FEE_BURDEN' && c.status === 'BLOCK'));

  // Omniston v1beta8 integratorFeeUnits / integratorFeeAsset
  const rV1Beta8 = evaluateOmnistonQuote({
    quoteId: 'pred-50pct-v1beta8',
    bidAssetAddress: usdtAddr,
    askAssetAddress: NATIVE_TON_ADDRESS,
    bidUnits: '500000000',
    askUnits: askTonUnits,
    integratorFeeAsset: usdtAddr,
    integratorFeeUnits: '250000000',
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(rV1Beta8.verdict, 'BLOCK');
  assert.equal(rV1Beta8.allowSignature, false);
  assert.equal(rV1Beta8.metrics.totalFeeBps, 5000);
});

// 28. Cross-decimal benign 10 bps TON->USDT protocol fee passes as SAFE + Omniston v1beta8 integratorFeePips support
test('evaluateOmnistonQuote approves benign 10 bps TON->USDT fee and evaluates v1beta8 integratorFeePips', () => {
  const nowSec = 1796600000;
  const usdtAddr = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
  const ctx = {
    nowSec,
    bidAsset: { contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton', decimals: 9, dex_price_usd: 5.0 },
    askAsset: { contract_address: usdtAddr, symbol: 'USD₮', decimals: 6, dex_price_usd: 1.0, verification: 'whitelist', mintable: true, admin_address: '0:abc', holders_count: 3000000 },
    pool: { address: 'EQPoolTonUsdt', tvl_usd: 4_000_000, volume_24h_usd: 900_000, lp_fee: 20, protocol_fee: 10 },
  };

  // Benign 0.1 TON (10 bps) protocol fee on 100 TON -> 500 USDT
  const benign = evaluateOmnistonQuote({
    quoteId: 'benign-10bps',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: usdtAddr,
    bidUnits: '100000000000',
    askUnits: '500000000',
    protocolFeeAsset: NATIVE_TON_ADDRESS,
    protocolFeeUnits: '100000000',
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(benign.verdict, 'SAFE');
  assert.equal(benign.allowSignature, true);
  assert.equal(benign.metrics.totalFeeBps, 10);
  assert.ok(benign.checks.some((c) => c.id === 'FEE_BURDEN' && c.status === 'SAFE'));

  // Omniston v1beta8 integratorFeePips: 3000 pips = 30 bps -> SAFE
  const pipsSafe = evaluateOmnistonQuote({
    quoteId: 'pips-30bps',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: usdtAddr,
    bidUnits: '100000000000',
    askUnits: '500000000',
    integratorFeePips: 3000,
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(pipsSafe.verdict, 'SAFE');
  assert.equal(pipsSafe.metrics.totalFeeBps, 30);

  // Omniston v1beta8 predatory integratorFeePips: 50000 pips = 500 bps -> BLOCK
  const pipsBlock = evaluateOmnistonQuote({
    quoteId: 'pips-500bps',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: usdtAddr,
    bidUnits: '100000000000',
    askUnits: '500000000',
    integratorFeePips: 50000,
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(pipsBlock.verdict, 'BLOCK');
  assert.equal(pipsBlock.allowSignature, false);
  assert.equal(pipsBlock.metrics.totalFeeBps, 500);

  // Unknown third-party fee asset fails closed as WARN (never SAFE)
  const thirdPartyFee = evaluateOmnistonQuote({
    quoteId: 'third-party-fee',
    bidAssetAddress: NATIVE_TON_ADDRESS,
    askAssetAddress: usdtAddr,
    bidUnits: '100000000000',
    askUnits: '500000000',
    integratorFeeAsset: 'EQThirdPartyUnknownFeeAsset1111111111111111111111',
    integratorFeeUnits: '1000000',
    quoteTimestamp: nowSec - 5,
    tradeStartDeadline: nowSec + 60,
    slippageBps: 50,
  }, ctx);
  assert.equal(thirdPartyFee.verdict, 'WARN');
  assert.equal(thirdPartyFee.allowSignature, false);
  assert.ok(thirdPartyFee.checks.some((c) => c.id === 'FEE_BURDEN' && c.status === 'WARN'));
});

// 29. Browser docs/index.html inline script syntax, mintable:null label, and SHA-256 receipt parity with src/guard.mjs
test('docs/index.html renders mintable=null as unknown (not fixed) and matches Node SHA-256 canonical receipt hash', () => {
  const html = readFileSync(resolve(ROOT, 'docs', 'index.html'), 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'expected inline <script> block in docs/index.html');
  const scriptSrc = scriptMatch[1];

  // Validate syntax via vm.Script (catches any browser JS syntax error)
  new vm.Script(scriptSrc, { filename: 'docs/index.html' });

  // Extract pure helpers (stableStringify & formatMintableLabel) and run them in a VM sandbox
  const fnSrcMatch = scriptSrc.match(/(function stableStringify[\s\S]*?function formatMintableLabel[\s\S]*?\n    \})/);
  assert.ok(fnSrcMatch, 'expected stableStringify and formatMintableLabel in docs/index.html');
  const sandbox = {};
  vm.runInNewContext(`${fnSrcMatch[1]}; this.stableStringify = stableStringify; this.formatMintableLabel = formatMintableLabel;`, sandbox);

  // mintable=null / undefined must NEVER render as "fixed"
  const nullLabel = sandbox.formatMintableLabel({ mintable: null });
  assert.ok(nullLabel.text.includes('unknown'), `expected unknown, got ${nullLabel.text}`);
  assert.equal(nullLabel.html.includes('fixed'), false);

  const undefLabel = sandbox.formatMintableLabel({});
  assert.ok(undefLabel.text.includes('unknown'));
  assert.equal(undefLabel.html.includes('fixed'), false);

  assert.equal(sandbox.formatMintableLabel({ mintable: true }).text, 'mintable');
  assert.equal(sandbox.formatMintableLabel({ mintable: false }).text, 'fixed');

  // Canonical receipt SHA-256 parity between docs/index.html stableStringify and src/guard.mjs computeReceiptHash
  const receiptA = {
    evaluatedAtSec: 1796600000,
    verdict: 'SAFE',
    schema: 'ton-omniston-ai-guard/receipt/v1',
    quoteId: 'parity-1',
    resolverName: 'STON.fi Direct / Omniston Sim',
    bidAddress: NATIVE_TON_ADDRESS,
    askAddress: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    metrics: { tradeUsd: 1000, expectedAskUsd: 997, routeSpreadBps: 30, slippageBps: 100, totalFeeBps: 0, estimatedPoolImpactBps: 0.6, poolTvlUsd: 3500000 },
    checks: [{ status: 'SAFE', id: 'SLIPPAGE_CAP', value: 100, threshold: '<= 150 bps', detail: 'ok' }],
  };
  const receiptB = {
    schema: receiptA.schema,
    quoteId: receiptA.quoteId,
    resolverName: receiptA.resolverName,
    bidAddress: receiptA.bidAddress,
    askAddress: receiptA.askAddress,
    verdict: receiptA.verdict,
    metrics: { poolTvlUsd: 3500000, estimatedPoolImpactBps: 0.6, totalFeeBps: 0, slippageBps: 100, routeSpreadBps: 30, expectedAskUsd: 997, tradeUsd: 1000 },
    checks: [{ detail: 'ok', threshold: '<= 150 bps', value: 100, id: 'SLIPPAGE_CAP', status: 'SAFE' }],
    evaluatedAtSec: 1796600000,
  };
  const browserHashA = createHash('sha256').update(sandbox.stableStringify(receiptA)).digest('hex');
  const browserHashB = createHash('sha256').update(sandbox.stableStringify(receiptB)).digest('hex');
  const nodeHash = computeReceiptHash(receiptB);
  assert.equal(browserHashA, nodeHash);
  assert.equal(browserHashB, nodeHash);
});

// 30. Live snapshot achieves full on-chain audit coverage with zero mintable=null and canonical USDe/tsUSDe SAFE
test('live docs/data/snapshot.json has full on-chain audit coverage and real canonical USDe/tsUSDe SAFE', () => {
  assert.equal(SNAPSHOT.summary.auditedJettons, SNAPSHOT.jettons.length);
  assert.ok(
    SNAPSHOT.summary.onchainVerifiedJettons >= Math.min(40, SNAPSHOT.jettons.length),
    `expected >= 40 on-chain verified jettons, got ${SNAPSHOT.summary.onchainVerifiedJettons}`,
  );
  assert.equal(SNAPSHOT.summary.unknownMintableJettons ?? 0, 0);
  assert.equal(SNAPSHOT.jettons.filter((j) => j.mintable === null || j.mintable === undefined).length, 0);

  const usde = SNAPSHOT.jettons.find((j) => j.contract_address === 'EQAIb6KmdfdDR7CN1GBqVJuP25iCnLKCvBlJ07Evuu2dzP5f');
  if (usde) {
    assert.equal(usde.verdict, 'SAFE');
    assert.ok(usde.flags.includes('CANONICAL_MINTABLE_ISSUER'));
  }
  const tsUsde = SNAPSHOT.jettons.find((j) => j.contract_address === 'EQDQ5UUyPHrLcQJlPAczd_fjxn8SLrlNQwolBznxCdSlfQwr');
  if (tsUsde) {
    assert.equal(tsUsde.verdict, 'SAFE');
    assert.ok(tsUsde.flags.includes('CANONICAL_MINTABLE_ISSUER'));
  }
});
