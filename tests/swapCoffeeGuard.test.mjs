import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { NATIVE_TON_ADDRESS } from '../src/guard.mjs';
import {
  INPUT_BOUNDS,
  SWAP_COFFEE_NATIVE_RAW,
  analyzeSwapCoffeePaths,
  assertValidSwapRequest,
  atomicUnitsToNumber,
  auditTokensDbJetton,
  compareTonAggregators,
  createSwapCoffeeAdapter,
  evaluateAggregatorComparison,
  humanToAtomicUnits,
  normalizeTonAddressKey,
  parseStrictFinite,
} from '../src/swapCoffeeGuard.mjs';
import { handleJsonRpcMessage, runCli } from '../bin/mcp-server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const SNAPSHOT = JSON.parse(readFileSync(resolve(ROOT, 'docs', 'data', 'snapshot.json'), 'utf8'));

const USDT_EQ = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
const USDT_RAW = '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const STON_EQ = 'EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO';

function makeCleanRoute(outputAmount = 78.92, inputAmount = 100) {
  return {
    input_amount: inputAmount,
    output_amount: outputAmount,
    input_usd: 79.05,
    output_usd: 78.92,
    recommended_gas: 0.3,
    price_impact: -0.00164,
    paths: [
      {
        blockchain: 'ton',
        dex: 'stonfi_v2',
        pool_address: 'EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4',
        swap: {
          result: 'fully_fulfilled',
          input_amount: inputAmount,
          output_amount: outputAmount,
        },
        recommended_gas: 0.3,
      },
    ],
  };
}

function makeCleanStonfiSim(askUnits = '78850000', offerUnits = '100000000000') {
  return {
    offer_address: NATIVE_TON_ADDRESS,
    ask_address: USDT_EQ,
    offer_units: offerUnits,
    ask_units: askUnits,
    price_impact: '0.00045',
    fee_percent: '0.0030',
    router: { major_version: 2 },
    gas_params: { gas_budget: '250000000' },
  };
}

function makeUsdtTokensDb() {
  return {
    address: USDT_RAW,
    symbol: 'USDT',
    name: 'Tether USD',
    decimals: 6,
    mintable: true,
    verification: 'WHITELISTED',
    market_stats: {
      holders_count: 3182000,
      price_usd: 1.0,
      tvl_usd: 16670000,
      trust_score: 100,
    },
    labels: [],
  };
}

// 1. Friendly EQ... and raw 0:... TON address equivalence
test('normalizeTonAddressKey unifies friendly EQ... and raw 0:... TON addresses', () => {
  assert.equal(normalizeTonAddressKey(USDT_EQ), USDT_RAW);
  assert.equal(normalizeTonAddressKey(NATIVE_TON_ADDRESS), SWAP_COFFEE_NATIVE_RAW);
  assert.equal(normalizeTonAddressKey('native'), SWAP_COFFEE_NATIVE_RAW);
  assert.equal(normalizeTonAddressKey('TON'), SWAP_COFFEE_NATIVE_RAW);
});

// 2. Happy path ALLOW + canonical SHA-256 receipt
test('evaluateAggregatorComparison returns ALLOW on tight spread with whitelisted canonical USDt', () => {
  const nowSec = 1765100000;
  const res = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec,
  });

  assert.equal(res.verdict, 'ALLOW');
  assert.equal(res.allowSignature, true);
  assert.equal(res.recommendedVenue, 'swap.coffee');
  assert.ok(res.metrics.spreadDeltaPct < 0.2);
  assert.equal(res.receipt.schema, 'ton-omniston-ai-guard/cross-aggregator-receipt/v1.1');
  assert.equal(res.receipt.receiptHash.length, 64);
});

// 3. Deterministic SHA-256 receipt invariance across key ordering
test('evaluateAggregatorComparison produces identical SHA-256 receipt across reordered input keys', () => {
  const nowSec = 1765100555;
  const a = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: 50,
    slippageBps: 80,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: { outputAmount: 39.42, priceImpactPct: 0.08, recommendedGasTon: 0.25 },
    swapCoffeeRoute: makeCleanRoute(39.46, 50),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec,
  });
  const b = evaluateAggregatorComparison({
    nowSec,
    outputJettonMeta: {
      labels: [],
      verification: 'WHITELISTED',
      mintable: true,
      decimals: 6,
      symbol: 'USDT',
      address: USDT_RAW,
      market_stats: { trust_score: 100, tvl_usd: 16670000, holders_count: 3182000, price_usd: 1.0 },
    },
    swapCoffeeRoute: makeCleanRoute(39.46, 50),
    stonfiQuote: { recommendedGasTon: 0.25, priceImpactPct: 0.08, outputAmount: 39.42 },
    outputDecimals: 6,
    inputDecimals: 9,
    slippageBps: 80,
    inputAmount: 50,
    outputToken: USDT_EQ,
    inputToken: 'TON',
  });

  assert.equal(a.verdict, 'ALLOW');
  assert.equal(a.receipt.receiptHash, b.receipt.receiptHash);
});

// 4. Cross-aggregator spread divergence -> CAUTION (1.8%) and BLOCK (6.2%)
test('evaluateAggregatorComparison flags moderate spread as CAUTION and severe spread (>3.5%) as BLOCK', () => {
  const cautionRes = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('77500000'), // 77.50 vs 78.92 (~1.80% delta)
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(cautionRes.verdict, 'CAUTION');
  assert.equal(cautionRes.allowSignature, false);
  assert.equal(cautionRes.requiresHumanConfirmation, true);

  const blockRes = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('73500000'), // 73.50 vs 78.92 (~6.87% delta)
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(blockRes.verdict, 'BLOCK');
  assert.equal(blockRes.allowSignature, false);
  assert.equal(blockRes.recommendedVenue, null);
  assert.ok(blockRes.checks.some((c) => c.id === 'CROSS_QUOTE_SPREAD' && c.status === 'BLOCK'));
});

// 5. Unverified Jetton -> CAUTION (fixed supply) vs BLOCK (active mintable or honeypot/low trust)
test('auditTokensDbJetton and evaluateAggregatorComparison distinguish unverified fixed-supply CAUTION vs unverified mintable/honeypot BLOCK', () => {
  const communityFixed = auditTokensDbJetton({
    address: '0:1111111111111111111111111111111111111111111111111111111111111111',
    symbol: 'MEME',
    verification: 'COMMUNITY',
    mintable: false,
    market_stats: { trust_score: 72, holders_count: 1800, tvl_usd: 85000 },
    labels: [{ label: 'meme' }],
  });
  assert.equal(communityFixed.verdict, 'CAUTION');

  const unverifiedMintable = auditTokensDbJetton({
    address: '0:2222222222222222222222222222222222222222222222222222222222222222',
    symbol: 'PAY',
    verification: 'COMMUNITY',
    mintable: true,
    market_stats: { trust_score: 42, holders_count: 120, tvl_usd: 50000 },
    labels: [],
  });
  assert.equal(unverifiedMintable.verdict, 'BLOCK');
  assert.ok(unverifiedMintable.flags.includes('UNVERIFIED_MINTABLE_ADMIN'));

  const honeypotLabeled = auditTokensDbJetton({
    address: '0:3333333333333333333333333333333333333333333333333333333333333333',
    symbol: 'TRAP',
    verification: 'WHITELISTED',
    mintable: false,
    market_stats: { trust_score: 80, holders_count: 900, tvl_usd: 90000 },
    labels: [{ label: 'suspected honeypot' }],
  });
  assert.equal(honeypotLabeled.verdict, 'BLOCK');
  assert.ok(honeypotLabeled.flags.includes('MALICIOUS_TOKEN_LABEL'));
});

// 6. Multi-hop / split complexity & partial leg fulfillment
test('evaluateAggregatorComparison flags multi-hop routes and blocks partially fulfilled swap.coffee legs', () => {
  const threeHopRoute = {
    input_amount: 100,
    output_amount: 78.9,
    price_impact: -0.002,
    recommended_gas: 0.9,
    paths: [
      {
        dex: 'stonfi_v2',
        swap: { result: 'fully_fulfilled', input_amount: 100, output_amount: 90 },
        next: [
          {
            dex: 'dedust',
            swap: { result: 'fully_fulfilled', input_amount: 90, output_amount: 82 },
            next: [
              {
                dex: 'stonfi_v2',
                swap: { result: 'fully_fulfilled', input_amount: 82, output_amount: 78.9 },
              },
            ],
          },
        ],
      },
    ],
  };

  const rCaution = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: threeHopRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(rCaution.verdict, 'CAUTION');
  assert.equal(rCaution.metrics.swapCoffeeMaxHops, 3);
  assert.deepEqual(rCaution.metrics.swapCoffeeDexes, ['dedust', 'stonfi_v2']);

  const partialRoute = structuredClone(threeHopRoute);
  partialRoute.paths[0].next[0].swap.result = 'partially_fulfilled';
  const rBlock = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: partialRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(rBlock.verdict, 'BLOCK');
  assert.ok(rBlock.checks.some((c) => c.id === 'ROUTE_COMPLEXITY' && c.status === 'BLOCK'));
});

// 7. Adversarial malformed / NaN / Infinity / negative / oversize / circular inputs
test('strict input bounds reject NaN, Infinity, negative numbers, identical tokens, oversize splits, and circular route graphs', () => {
  assert.equal(parseStrictFinite(NaN).ok, false);
  assert.equal(parseStrictFinite(Infinity).ok, false);
  assert.equal(parseStrictFinite('NaN').ok, false);
  assert.equal(parseStrictFinite('').ok, false);
  assert.equal(parseStrictFinite(true).ok, false);

  assert.throws(
    () => assertValidSwapRequest({ inputToken: 'TON', outputToken: USDT_EQ, inputAmount: NaN }),
    RangeError,
  );
  assert.throws(
    () => assertValidSwapRequest({ inputToken: 'TON', outputToken: USDT_EQ, inputAmount: -5 }),
    RangeError,
  );
  assert.throws(
    () => assertValidSwapRequest({ inputToken: USDT_EQ, outputToken: USDT_RAW, inputAmount: 10 }),
    RangeError,
  );
  assert.throws(
    () => assertValidSwapRequest({ inputToken: 'TON', outputToken: USDT_EQ, inputAmount: 10, slippageBps: Infinity }),
    RangeError,
  );
  assert.throws(() => humanToAtomicUnits(0, 9), RangeError);

  // Oversized splits (> 20)
  const oversizedPaths = Array.from({ length: INPUT_BOUNDS.MAX_ROUTE_SPLITS + 1 }, () => ({
    dex: 'stonfi_v2',
    swap: { result: 'fully_fulfilled', input_amount: 1, output_amount: 1 },
  }));
  const overRes = analyzeSwapCoffeePaths(oversizedPaths);
  assert.ok(overRes.violations.length > 0);

  // Circular graph reference
  const cyclicLeg = { dex: 'stonfi_v2', swap: { result: 'fully_fulfilled', input_amount: 10, output_amount: 10 } };
  cyclicLeg.next = [cyclicLeg];
  const cycRes = analyzeSwapCoffeePaths([cyclicLeg]);
  assert.ok(cycRes.violations.some((v) => v.includes('Circular')));

  // Direct evaluateAggregatorComparison fail-closed BLOCK on NaN slippage & malformed quote
  const evalBad = evaluateAggregatorComparison({
    inputToken: 'TON',
    outputToken: USDT_EQ,
    inputAmount: NaN,
    slippageBps: -50,
    stonfiQuote: { outputAmount: Infinity },
    swapCoffeeRoute: { input_amount: 10, output_amount: NaN, paths: oversizedPaths },
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(evalBad.verdict, 'BLOCK');
  assert.equal(evalBad.allowSignature, false);
  assert.ok(evalBad.checks.some((c) => c.id === 'INPUT_BOUNDS' && c.status === 'BLOCK'));
});

// 8. Mockable adapter: 429 retry recovery + offline fail-closed behavior
test('createSwapCoffeeAdapter retries HTTP 429 cleanly and compareTonAggregators fails closed when offline', async () => {
  let routeAttempts = 0;
  const mockFetch = async (url) => {
    if (url.includes('tokens.swap.coffee')) {
      return new Response(JSON.stringify(makeUsdtTokensDb()), { status: 200 });
    }
    if (url.includes('backend.swap.coffee/v1/route')) {
      routeAttempts += 1;
      if (routeAttempts === 1) {
        return new Response('Too Many Requests', { status: 429 });
      }
      return new Response(JSON.stringify(makeCleanRoute(78.95, 100)), { status: 200 });
    }
    if (url.includes('api.ston.fi/v1/swap/simulate')) {
      return new Response(JSON.stringify(makeCleanStonfiSim('78840000')), { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  const adapter = createSwapCoffeeAdapter({ fetchImpl: mockFetch, retryDelayMs: 0 });
  const okRes = await compareTonAggregators(
    { inputToken: 'TON', outputToken: 'USDT', inputAmount: 100, slippageBps: 100 },
    { snapshot: SNAPSHOT, adapter },
  );
  assert.equal(routeAttempts, 2);
  assert.equal(okRes.verdict, 'ALLOW');
  assert.equal(okRes.upstreamStatus.swapCoffeeRoute, 'live-ok');
  assert.equal(okRes.upstreamStatus.stonfi, 'live-ok');

  // Total upstream failure with no snapshot fallback -> fail-closed BLOCK
  const deadAdapter = createSwapCoffeeAdapter({
    fetchImpl: async () => new Response('Bad Gateway', { status: 502 }),
    retryDelayMs: 0,
  });
  const failClosed = await compareTonAggregators(
    { inputToken: STON_EQ, outputToken: 'EQUnknownAsset000000000000000000000000000000000000', inputAmount: 25 },
    { snapshot: null, adapter: deadAdapter },
  );
  assert.equal(failClosed.verdict, 'BLOCK');
  assert.equal(failClosed.allowSignature, false);
  assert.equal(failClosed.metrics.stonfiOutputAmount, null);
  assert.equal(failClosed.metrics.swapCoffeeOutputAmount, null);
});

// 9. 5th MCP tool `compare_ton_aggregators` JSON-RPC end-to-end + CLI test
test('5th MCP tool compare_ton_aggregators and CLI compare subcommand execute deterministically', async () => {
  const rpcValid = await handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 501,
    method: 'tools/call',
    params: {
      name: 'compare_ton_aggregators',
      arguments: {
        inputToken: 'TON',
        outputToken: 'USDT',
        inputAmount: 100,
        slippageBps: 100,
        live: false,
        stonfiQuote: makeCleanStonfiSim('78850000'),
        swapCoffeeRoute: makeCleanRoute(78.91, 100),
        outputJettonMeta: makeUsdtTokensDb(),
      },
    },
  });
  assert.equal(rpcValid.result.isError, false);
  const parsed = JSON.parse(rpcValid.result.content[0].text);
  assert.equal(parsed.result.verdict, 'ALLOW');
  assert.equal(parsed.result.receipt.receiptHash.length, 64);

  // Malformed negative amount via MCP -> isError: true
  const rpcBad = await handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 502,
    method: 'tools/call',
    params: {
      name: 'compare_ton_aggregators',
      arguments: {
        inputToken: 'TON',
        outputToken: 'USDT',
        inputAmount: -999,
        live: false,
      },
    },
  });
  assert.equal(rpcBad.result.isError, true);

  // CLI version & offline compare check
  const outLines = [];
  const codeVer = await runCli(['--version'], { out: (s) => outLines.push(s), err: () => {} });
  assert.equal(codeVer, 0);
  assert.equal(outLines[0], '1.1.1');

  const cmpLines = [];
  const codeCmp = await runCli(
    ['compare', '--from', 'TON', '--to', 'USDT', '--amount', '100', '--offline'],
    { out: (s) => cmpLines.push(s), err: () => {} },
  );
  assert.equal(codeCmp, 0);
  const cliJson = JSON.parse(cmpLines[0]);
  assert.equal(cliJson.result.verdict, 'CAUTION'); // Offline single-venue snapshot model -> CAUTION
});

// 10. Regression: missing leg swap/result & blacklisted/unverified intermediate hop tokens inside paths
test('analyzeSwapCoffeePaths and evaluateAggregatorComparison reject missing swap.result and screen intermediate hop tokens', () => {
  const missingSwapLeg = analyzeSwapCoffeePaths([{ dex: 'stonfi_v2' }]);
  assert.equal(missingSwapLeg.allFulfilled, false);
  assert.ok(missingSwapLeg.violations.some((v) => v.includes('missing swap')));

  const missingResultLeg = analyzeSwapCoffeePaths([
    { dex: 'stonfi_v2', swap: { input_amount: 10, output_amount: 10 } },
  ]);
  assert.equal(missingResultLeg.allFulfilled, false);
  assert.ok(missingResultLeg.violations.some((v) => v.includes('missing swap.result')));

  // Multi-hop route traversing a BLACKLISTED intermediate token -> BLOCK
  const blacklistedHopRoute = {
    input_amount: 100,
    output_amount: 78.95,
    price_impact: -0.002,
    recommended_gas: 0.55,
    paths: [
      {
        dex: 'stonfi_v2',
        output_token: {
          address: { blockchain: 'ton', address: 'EQBadIntermediate0000000000000000000000000000000' },
          metadata: { symbol: 'RUGMID', verification: 'blacklisted', listed: false },
        },
        swap: { result: 'fully_fulfilled', input_amount: 100, output_amount: 500 },
        next: [
          {
            dex: 'dedust',
            input_token: {
              address: { blockchain: 'ton', address: 'EQBadIntermediate0000000000000000000000000000000' },
              metadata: { symbol: 'RUGMID', verification: 'blacklisted', listed: false },
            },
            swap: { result: 'fully_fulfilled', input_amount: 500, output_amount: 78.95 },
          },
        ],
      },
    ],
  };
  const blkRes = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: blacklistedHopRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(blkRes.verdict, 'BLOCK');
  assert.ok(blkRes.checks.some((c) => c.id === 'ROUTE_COMPLEXITY' && c.status === 'BLOCK' && c.detail.includes('RUGMID')));

  // 2-hop route (within cautionMaxHops=2) traversing an unverified COMMUNITY intermediate token -> CAUTION (never ALLOW)
  const unverifiedHopRoute = structuredClone(blacklistedHopRoute);
  unverifiedHopRoute.paths[0].output_token.metadata = { symbol: 'MIDMEME', verification: 'community', listed: true };
  unverifiedHopRoute.paths[0].next[0].input_token.metadata = { symbol: 'MIDMEME', verification: 'community', listed: true };
  const cautRes = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: unverifiedHopRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(cautRes.verdict, 'CAUTION');
  assert.ok(cautRes.checks.some((c) => c.id === 'ROUTE_COMPLEXITY' && c.status === 'CAUTION' && c.detail.includes('MIDMEME')));
});

// 11. Regression: null input_usd/output_usd/price_impact on unpriced tokens & |price_impact| > 1 on illiquid pools
test('normalizeSwapCoffeeRoute handles null USD/impact fields as unpriced CAUTION and |price_impact| > 1 as PRICE_IMPACT BLOCK', () => {
  const unpricedRoute = makeCleanRoute(78.92, 100);
  unpricedRoute.input_usd = null;
  unpricedRoute.output_usd = null;
  unpricedRoute.price_impact = null;

  const unpricedEval = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: unpricedRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(unpricedEval.verdict, 'CAUTION');
  assert.ok(unpricedEval.checks.some((c) => c.id === 'INPUT_BOUNDS' && c.status === 'ALLOW'));
  assert.ok(unpricedEval.checks.some((c) => c.id === 'PRICE_IMPACT' && c.status === 'CAUTION'));

  const extremeImpactRoute = makeCleanRoute(78.95, 100);
  extremeImpactRoute.price_impact = -1.35; // -135% severe illiquid price impact
  const extremeEval = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('78850000'),
    swapCoffeeRoute: extremeImpactRoute,
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(extremeEval.verdict, 'BLOCK');
  assert.ok(extremeEval.checks.some((c) => c.id === 'INPUT_BOUNDS' && c.status === 'ALLOW'));
  assert.ok(extremeEval.checks.some((c) => c.id === 'PRICE_IMPACT' && c.status === 'BLOCK'));
});

// 12. Regression: mintable:null/undefined and market_stats:null fail closed to CAUTION (never ALLOW)
test('auditTokensDbJetton flags mintable=null as UNKNOWN_MINT_AUTHORITY and market_stats=null as MISSING_MARKET_STATS', () => {
  const unknownMint = auditTokensDbJetton({
    address: '0:4444444444444444444444444444444444444444444444444444444444444444',
    symbol: 'MYST',
    verification: 'WHITELISTED',
    mintable: null,
    market_stats: { trust_score: 95, holders_count: 10000, tvl_usd: 500000 },
    labels: [],
  });
  assert.equal(unknownMint.mintable, null);
  assert.equal(unknownMint.verdict, 'CAUTION');
  assert.ok(unknownMint.flags.includes('UNKNOWN_MINT_AUTHORITY'));

  const noStats = auditTokensDbJetton({
    address: '0:5555555555555555555555555555555555555555555555555555555555555555',
    symbol: 'EMPTY',
    verification: 'WHITELISTED',
    mintable: false,
    market_stats: null,
    labels: [],
  });
  assert.equal(noStats.verdict, 'CAUTION');
  assert.ok(noStats.flags.includes('MISSING_MARKET_STATS'));
});

// 13. Regression: exact string-to-BigInt decimal conversion & venue quote inputAmount mismatch BLOCK
test('humanToAtomicUnits and atomicUnitsToNumber preserve 17+ digit precision and block mismatched venue quote sizes', () => {
  assert.equal(humanToAtomicUnits('99999999.123456789', 9), '99999999123456789');
  assert.equal(humanToAtomicUnits('1.5e6', 6), '1500000000000');
  assert.equal(humanToAtomicUnits('1.000000000000000005', 18), '1000000000000000005');

  const conv18 = atomicUnitsToNumber('3410389800000000000000', 18);
  assert.equal(conv18.ok, true);
  assert.equal(conv18.value, 3410.3898);

  // Stale 10 TON quote replayed for a 100 TON comparison request -> INPUT_BOUNDS BLOCK
  const mismatchEval = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: makeCleanStonfiSim('7885000', '10000000000'), // 10 TON instead of 100 TON
    swapCoffeeRoute: makeCleanRoute(7.892, 10),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec: 1765100000,
  });
  assert.equal(mismatchEval.verdict, 'BLOCK');
  assert.ok(mismatchEval.checks.some((c) => c.id === 'INPUT_BOUNDS' && c.status === 'BLOCK' && c.detail.includes('mismatches requested inputAmount')));
});

// 14. Regression: expired Omniston RFQ tradeStartDeadline & v1beta8 cross-decimal integratorFeeUnits/Pips BLOCK
test('evaluateAggregatorComparison blocks expired Omniston RFQ quotes and predatory v1beta8 integrator fees', () => {
  const nowSec = 1765100000;
  const expiredRfq = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: {
      quoteId: 'rfq-exp',
      bidAssetAddress: NATIVE_TON_ADDRESS,
      askAssetAddress: USDT_EQ,
      bidUnits: '100000000000',
      askUnits: '78900000',
      priceImpactPct: 0.05,
      quoteTimestamp: nowSec - 120,
      tradeStartDeadline: nowSec - 5,
    },
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec,
  });
  assert.equal(expiredRfq.verdict, 'BLOCK');
  assert.ok(expiredRfq.checks.some((c) => c.id === 'QUOTE_FRESHNESS' && c.status === 'BLOCK'));

  // Predatory 10% (10 TON out of 100 TON bid) cross-decimal integratorFeeUnits -> FEE_BURDEN BLOCK
  const highFeeRfq = evaluateAggregatorComparison({
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: USDT_EQ,
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 6,
    stonfiQuote: {
      quoteId: 'rfq-pred-fee',
      bidAssetAddress: NATIVE_TON_ADDRESS,
      askAssetAddress: USDT_EQ,
      bidUnits: '100000000000',
      askUnits: '78900000',
      integratorFeeAsset: NATIVE_TON_ADDRESS,
      integratorFeeUnits: '10000000000', // 10 TON = 10% of bid!
      priceImpactPct: 0.05,
      quoteTimestamp: nowSec - 10,
      tradeStartDeadline: nowSec + 60,
    },
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: makeUsdtTokensDb(),
    nowSec,
  });
  assert.equal(highFeeRfq.verdict, 'BLOCK');
  assert.ok(highFeeRfq.checks.some((c) => c.id === 'FEE_BURDEN' && c.status === 'BLOCK'));
});

// 15. Regression: uncached 6-decimal input Jetton resolves decimals before STON.fi simulate + adapter host pacing
test('compareTonAggregators resolves uncached input decimals before STON.fi simulate and enforces swap.coffee pacing', async () => {
  const UNLISTED_6DEC = 'EQD4P32U10snNoIavoq6cYPTQR82ewAjO20epigrWRAup54_';
  let stonfiUnitsCaptured = null;
  const swapCoffeeTimestamps = [];

  const mockFetch = async (url) => {
    if (url.includes('swap.coffee')) {
      swapCoffeeTimestamps.push(Date.now());
    }
    if (url.includes('tokens.swap.coffee')) {
      // Simulate TokensDB miss for input token, hit for USDT output
      if (url.includes(encodeURIComponent(UNLISTED_6DEC))) {
        return new Response('Not Found', { status: 404 });
      }
      return new Response(JSON.stringify(makeUsdtTokensDb()), { status: 200 });
    }
    if (url.includes('backend.swap.coffee/v1/route')) {
      const route = makeCleanRoute(50.1, 100);
      route.input_token = { address: { blockchain: 'ton', address: UNLISTED_6DEC }, metadata: { symbol: 'HYDRA', decimals: 6 } };
      route.output_token = { address: { blockchain: 'ton', address: USDT_EQ }, metadata: { symbol: 'USDT', decimals: 6 } };
      return new Response(JSON.stringify(route), { status: 200 });
    }
    if (url.includes('api.ston.fi/v1/swap/simulate')) {
      const u = new URL(url);
      stonfiUnitsCaptured = u.searchParams.get('units');
      return new Response(JSON.stringify({
        offer_address: UNLISTED_6DEC,
        ask_address: USDT_EQ,
        offer_units: stonfiUnitsCaptured,
        ask_units: '50050000',
        price_impact: '0.0010',
        fee_percent: '0.0030',
      }), { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  const adapter = createSwapCoffeeAdapter({ fetchImpl: mockFetch, minIntervalMs: 35, retryDelayMs: 0 });
  const res = await compareTonAggregators(
    { inputToken: UNLISTED_6DEC, outputToken: USDT_EQ, inputAmount: 100, slippageBps: 100 },
    { snapshot: null, adapter },
  );

  // Must use 6 decimals ('100000000'), NEVER unverified default 9 decimals ('100000000000')
  assert.equal(stonfiUnitsCaptured, '100000000');
  assert.equal(swapCoffeeTimestamps.length, 3);
  assert.ok(swapCoffeeTimestamps[1] - swapCoffeeTimestamps[0] >= 25, 'expected >=25ms pacer gap between swap.coffee calls');
  assert.ok(swapCoffeeTimestamps[2] - swapCoffeeTimestamps[1] >= 25, 'expected >=25ms pacer gap before /v1/route');
  assert.equal(res.verdict, 'BLOCK'); // Unverified off-snapshot input token without metadata fails closed
});

// 16. Regression: Browser docs/index.html bit-for-bit SHA-256 cross-aggregator receipt parity with Node + DAG node cap
test('docs/index.html evaluateCrossComparisonBrowser produces bit-for-bit identical SHA-256 receipts to Node evaluateAggregatorComparison', () => {
  const html = readFileSync(resolve(ROOT, 'docs', 'index.html'), 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'expected inline <script> in docs/index.html');
  const scriptSrc = scriptMatch[1];

  const startIdx = scriptSrc.indexOf('const NATIVE_TON_ADDR =');
  const endMarker = 'async function renderCrossComparison(';
  const endIdx = scriptSrc.indexOf(endMarker);
  assert.ok(startIdx !== -1 && endIdx > startIdx, 'expected cross-aggregator pure functions in docs/index.html');

  // Extract round, stableStringify, normalizeTonAddressKey, analyzeSwapCoffeePathsBrowser, evaluateCrossComparisonBrowser
  const helperSlice = scriptSrc.slice(startIdx, endIdx);
  const sandbox = { atob: globalThis.atob, Uint8Array, Math, Number, String, Array, Object, Set, WeakSet, BigInt, JSON, Date, TypeError };
  vm.runInNewContext(
    `${helperSlice}\nthis.stableStringify = stableStringify;\nthis.evaluateCrossComparisonBrowser = evaluateCrossComparisonBrowser;\nthis.analyzeSwapCoffeePathsBrowser = analyzeSwapCoffeePathsBrowser;`,
    sandbox,
  );

  const scenarios = [
    {
      inputToken: NATIVE_TON_ADDRESS,
      outputToken: USDT_EQ,
      inputAmount: 100,
      slippageBps: 100,
      inputDecimals: 9,
      outputDecimals: 6,
      stonfiQuote: makeCleanStonfiSim('78850000'),
      swapCoffeeRoute: makeCleanRoute(78.92, 100),
      outputJettonMeta: makeUsdtTokensDb(),
      nowSec: 1765100000,
    },
    {
      inputToken: NATIVE_TON_ADDRESS,
      outputToken: '0:336f8d8527d265de1ce7262135c0cbfeb989c0acab34efd7308c9abb098e3a9f',
      inputAmount: 100,
      slippageBps: 180,
      inputDecimals: 9,
      outputDecimals: 9,
      stonfiQuote: makeCleanStonfiSim('73500000000', '100000000000'),
      swapCoffeeRoute: makeCleanRoute(78.92, 100),
      outputJettonMeta: {
        address: '0:336f8d8527d265de1ce7262135c0cbfeb989c0acab34efd7308c9abb098e3a9f',
        symbol: 'AKO',
        decimals: 9,
        mintable: true,
        verification: 'COMMUNITY',
        market_stats: { holders_count: 39, tvl_usd: 93785, trust_score: 41 },
        labels: [],
      },
      nowSec: 1765100123,
    },
  ];

  for (const sc of scenarios) {
    const nodeRes = evaluateAggregatorComparison(sc);
    const browserRes = sandbox.evaluateCrossComparisonBrowser(sc);
    const browserHash = createHash('sha256').update(sandbox.stableStringify(browserRes.receiptBody)).digest('hex');
    assert.equal(browserRes.verdict, nodeRes.verdict);
    assert.equal(browserHash, nodeRes.receipt.receiptHash);
  }

  // Parity check for policyOverrides (allowUnverifiedMintable=true) + v1beta8 integratorFeeUnits/Pips
  const v1beta8PolicyScenario = {
    inputToken: NATIVE_TON_ADDRESS,
    outputToken: '0:336f8d8527d265de1ce7262135c0cbfeb989c0acab34efd7308c9abb098e3a9f',
    inputAmount: 100,
    slippageBps: 100,
    inputDecimals: 9,
    outputDecimals: 9,
    stonfiQuote: {
      bidAssetAddress: NATIVE_TON_ADDRESS,
      askAssetAddress: '0:336f8d8527d265de1ce7262135c0cbfeb989c0acab34efd7308c9abb098e3a9f',
      bidUnits: '100000000000',
      askUnits: '78850000000',
      integratorFeeAsset: NATIVE_TON_ADDRESS,
      integratorFeeUnits: '2000000000', // 2.0% fee -> CAUTION
      integratorFeePips: 1000,          // +0.10% = 2.1% total fee
      priceImpactPct: 0.12,
    },
    swapCoffeeRoute: makeCleanRoute(78.92, 100),
    outputJettonMeta: {
      address: '0:336f8d8527d265de1ce7262135c0cbfeb989c0acab34efd7308c9abb098e3a9f',
      symbol: 'AKO',
      decimals: 9,
      mintable: true,
      verification: 'COMMUNITY',
      market_stats: { holders_count: 300, tvl_usd: 93785, trust_score: 70 },
      labels: [],
    },
    nowSec: 1765100999,
  };
  const policyOverride = { allowUnverifiedMintable: true };
  const nodeOver = evaluateAggregatorComparison(v1beta8PolicyScenario, policyOverride);
  const browserOver = sandbox.evaluateCrossComparisonBrowser(v1beta8PolicyScenario, policyOverride);
  const browserOverHash = createHash('sha256').update(sandbox.stableStringify(browserOver.receiptBody)).digest('hex');
  assert.equal(nodeOver.verdict, 'CAUTION');
  assert.equal(browserOver.verdict, 'CAUTION');
  assert.equal(browserOverHash, nodeOver.receipt.receiptHash);

  // Browser DAG DoS protection: 10x10 wide fanout (> 64 total legs) halts immediately with violations
  const wideChildren = Array.from({ length: 10 }, () => ({
    dex: 'dedust',
    swap: { result: 'fully_fulfilled', input_amount: 1, output_amount: 1 },
  }));
  const wideRoots = Array.from({ length: 10 }, () => ({
    dex: 'stonfi_v2',
    swap: { result: 'fully_fulfilled', input_amount: 10, output_amount: 10 },
    next: wideChildren,
  }));
  const browserDag = sandbox.analyzeSwapCoffeePathsBrowser(wideRoots);
  assert.ok(browserDag.violations.some((v) => v.includes('MAX_ROUTE_NODES')));
});
