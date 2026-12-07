import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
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
    'scripts/refresh-snapshot.mjs',
    'bin/mcp-server.mjs',
    'tests/guard.test.mjs',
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

// 19. MCP JSON-RPC direct handler: initialize & tools/list returns 4 tools
test('MCP server initialize and tools/list expose all 4 required tools', async () => {
  const initResp = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initResp.result.serverInfo.name, 'ton-omniston-ai-guard');

  const listResp = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  assert.equal(listResp.result.tools.length, 4);
  const names = listResp.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    'ton_jetton_risk_audit',
    'stonfi_pool_depth_scan',
    'omniston_quote_guard',
    'ton_swap_redline_check',
  ]);
  assert.equal(TOOLS.length, 4);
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
