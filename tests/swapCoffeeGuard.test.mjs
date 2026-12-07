import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { NATIVE_TON_ADDRESS } from '../src/guard.mjs';
import {
  INPUT_BOUNDS,
  SWAP_COFFEE_NATIVE_RAW,
  analyzeSwapCoffeePaths,
  assertValidSwapRequest,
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
  assert.equal(outLines[0], '1.1.0');

  const cmpLines = [];
  const codeCmp = await runCli(
    ['compare', '--from', 'TON', '--to', 'USDT', '--amount', '100', '--offline'],
    { out: (s) => cmpLines.push(s), err: () => {} },
  );
  assert.equal(codeCmp, 0);
  const cliJson = JSON.parse(cmpLines[0]);
  assert.equal(cliJson.result.verdict, 'CAUTION'); // Offline single-venue snapshot model -> CAUTION
});
