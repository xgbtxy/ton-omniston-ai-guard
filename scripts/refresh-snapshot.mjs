#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  NATIVE_TON_ADDRESS,
  analyzePoolDepth,
  auditJetton,
} from '../src/guard.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const OUTPUT_PATH = resolve(ROOT, 'docs', 'data', 'snapshot.json');

const USER_AGENT = 'ton-omniston-ai-guard/1.0 (+https://github.com/xgbtxy/ton-omniston-ai-guard)';
const MIN_POOLS_REQUIRED = 30;
const MIN_JETTONS_REQUIRED = 15;
const TOP_POOLS_LIMIT = 120;
const TOP_JETTONS_AUDIT_LIMIT = 45;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function toNum(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function round(v, d = 2) {
  const f = 10 ** d;
  return Math.round(v * f) / f;
}

async function fetchJson(url, timeoutMs = 25000, { retries = 3, baseDelayMs = 1500, headers = {} } = {}) {
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...headers },
        signal: ctrl.signal,
      });
      if (res.ok) {
        return await res.json();
      }
      const retryable = res.status === 429 || res.status >= 500;
      lastErr = new Error(`HTTP ${res.status} for ${url}`);
      if (!retryable || attempt === retries) {
        throw lastErr;
      }
      const retryAfterSec = Number(res.headers.get('retry-after'));
      const waitMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
        ? Math.min(15000, retryAfterSec * 1000)
        : baseDelayMs * (attempt + 1) + Math.floor(Math.random() * 250);
      await sleep(waitMs);
    } catch (err) {
      lastErr = err;
      if (attempt === retries) throw lastErr;
      await sleep(baseDelayMs * (attempt + 1));
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr || new Error(`Failed to fetch ${url}`);
}

async function fetchJettonOnchainAudit(address) {
  const tonapiHeaders = process.env.TONAPI_KEY
    ? { Authorization: `Bearer ${process.env.TONAPI_KEY}` }
    : {};
  // Primary: TonAPI v2 (includes verification, holders_count, mintable, admin)
  try {
    const data = await fetchJson(
      `https://tonapi.io/v2/jettons/${encodeURIComponent(address)}`,
      12000,
      { retries: 3, baseDelayMs: 1600, headers: tonapiHeaders },
    );
    return {
      source: 'tonapi',
      mintable: typeof data.mintable === 'boolean' ? data.mintable : null,
      admin_address: data.admin?.address || null,
      admin_is_scam: Boolean(data.admin?.is_scam),
      verification: data.verification || 'none',
      holders_count: data.holders_count !== undefined && data.holders_count !== null ? toNum(data.holders_count, null) : null,
      total_supply: data.total_supply || null,
    };
  } catch {
    // Fallback: TonCenter v3
    try {
      const tc = await fetchJson(
        `https://toncenter.com/api/v3/jetton/masters?address=${encodeURIComponent(address)}&limit=1`,
        12000,
        { retries: 2, baseDelayMs: 1600 },
      );
      const item = tc?.jetton_masters?.[0];
      if (item) {
        return {
          source: 'toncenter',
          mintable: typeof item.mintable === 'boolean' ? item.mintable : null,
          admin_address: item.admin_address || null,
          admin_is_scam: false,
          verification: 'unknown',
          holders_count: null,
          total_supply: item.total_supply || null,
        };
      }
    } catch {
      // Fallback to STON.fi metadata only
    }
  }
  return {
    source: 'stonfi-only',
    mintable: null,
    admin_address: null,
    admin_is_scam: false,
    verification: 'unknown',
    holders_count: null,
    total_supply: null,
  };
}

function formatUtcIsoNoMs(date) {
  return date.toISOString().slice(0, 19);
}

export async function buildSnapshot() {
  const now = new Date();
  const since = new Date(now.getTime() - 24 * 60 * 60 * 1000);

  console.log('[refresh] Fetching STON.fi assets, pools, markets, and 24h DEX stats...');
  const [assetsResp, poolsResp, marketsResp, dexStatsResp] = await Promise.all([
    fetchJson('https://api.ston.fi/v1/assets', 45000),
    fetchJson('https://api.ston.fi/v1/pools', 45000),
    fetchJson('https://api.ston.fi/v1/markets', 30000).catch(() => ({ pairs: [] })),
    fetchJson(
      `https://api.ston.fi/v1/stats/dex?since=${encodeURIComponent(formatUtcIsoNoMs(since))}&until=${encodeURIComponent(formatUtcIsoNoMs(now))}`,
      20000,
    ).catch(() => null),
  ]);

  const assetList = Array.isArray(assetsResp?.asset_list) ? assetsResp.asset_list : [];
  const poolList = Array.isArray(poolsResp?.pool_list) ? poolsResp.pool_list : [];
  const marketPairsCount = Array.isArray(marketsResp?.pairs) ? marketsResp.pairs.length : 0;

  const assetByAddr = new Map();
  for (const a of assetList) {
    if (a?.contract_address) assetByAddr.set(a.contract_address, a);
  }

  // Filter & sort top active pools by TVL
  const activePools = poolList
    .filter((p) => {
      if (!p || p.deprecated) return false;
      const tvl = toNum(p.lp_total_supply_usd, 0);
      const r0 = toNum(p.reserve0, 0);
      const r1 = toNum(p.reserve1, 0);
      return tvl >= 1000 && r0 > 0 && r1 > 0 && assetByAddr.has(p.token0_address) && assetByAddr.has(p.token1_address);
    })
    .sort((a, b) => toNum(b.lp_total_supply_usd, 0) - toNum(a.lp_total_supply_usd, 0))
    .slice(0, TOP_POOLS_LIMIT);

  // Aggregate pool TVL per token across top pools
  const tokenTvlMap = new Map();
  for (const p of activePools) {
    const tvl = toNum(p.lp_total_supply_usd, 0);
    tokenTvlMap.set(p.token0_address, (tokenTvlMap.get(p.token0_address) || 0) + tvl / 2);
    tokenTvlMap.set(p.token1_address, (tokenTvlMap.get(p.token1_address) || 0) + tvl / 2);
  }

  // Select top Jettons to enrich with live on-chain TonAPI/TonCenter audit
  const rankedAddresses = [...tokenTvlMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([addr]) => addr);

  // Ensure native TON is always included first if present
  const selectedAddresses = rankedAddresses.slice(0, TOP_JETTONS_AUDIT_LIMIT);
  if (assetByAddr.has(NATIVE_TON_ADDRESS) && !selectedAddresses.includes(NATIVE_TON_ADDRESS)) {
    selectedAddresses.unshift(NATIVE_TON_ADDRESS);
  }

  console.log(`[refresh] Auditing ${selectedAddresses.length} top TON assets on-chain via TonAPI/TonCenter...`);
  const onchainMap = new Map();
  const nonNative = selectedAddresses.filter((a) => a !== NATIVE_TON_ADDRESS);

  // Pace sequentially (~1 req/1.15s) to stay strictly under unauthenticated TonAPI v2 1 req/s rate limits
  const BATCH_SIZE = 1;
  const PACING_MS = process.env.TONAPI_KEY ? 250 : 1150;
  for (let i = 0; i < nonNative.length; i += BATCH_SIZE) {
    const batch = nonNative.slice(i, i + BATCH_SIZE);
    const results = await Promise.all(batch.map((addr) => fetchJettonOnchainAudit(addr)));
    batch.forEach((addr, idx) => onchainMap.set(addr, results[idx]));
    if (i + BATCH_SIZE < nonNative.length) await sleep(PACING_MS);
  }

  const jettons = selectedAddresses.map((addr) => {
    const raw = assetByAddr.get(addr);
    const isNative = addr === NATIVE_TON_ADDRESS;
    const chain = onchainMap.get(addr) || {
      source: isNative ? 'native' : 'stonfi-only',
      mintable: isNative ? false : null,
      admin_address: null,
      admin_is_scam: false,
      verification: isNative ? 'whitelist' : 'unknown',
      holders_count: null,
      total_supply: null,
    };

    const symbol = isNative ? 'TON' : (raw.symbol || 'UNKNOWN');
    const displayName = isNative ? 'Toncoin' : (raw.display_name || symbol);

    const merged = {
      contract_address: addr,
      symbol,
      display_name: displayName,
      decimals: toNum(raw.decimals, 9),
      kind: isNative ? 'Ton' : (raw.kind || 'Jetton'),
      dex_price_usd: toNum(raw.dex_price_usd ?? raw.dex_usd_price, 0),
      third_party_price_usd: toNum(raw.third_party_price_usd ?? raw.third_party_usd_price, 0),
      blacklisted: Boolean(raw.blacklisted),
      deprecated: Boolean(raw.deprecated),
      community: Boolean(raw.community),
      taxable: Boolean(raw.taxable),
      popularity_index: round(toNum(raw.popularity_index, 0), 2),
      aggregate_pool_tvl_usd: round(tokenTvlMap.get(addr) || 0, 2),
      audit_source: chain.source,
      mintable: chain.mintable,
      admin_address: chain.admin_address,
      admin_is_scam: chain.admin_is_scam,
      verification: chain.verification,
      holders_count: chain.holders_count,
    };

    const audit = auditJetton(merged);
    return {
      ...merged,
      risk_score: audit.riskScore,
      risk_tier: audit.riskTier,
      verdict: audit.verdict,
      flags: audit.flags,
      redlines: audit.redlines,
      price_divergence_bps: audit.priceDivergenceBps ?? 0,
    };
  });

  const jettonByAddr = new Map(jettons.map((j) => [j.contract_address, j]));

  const pools = activePools.map((p) => {
    const a0 = jettonByAddr.get(p.token0_address) || assetByAddr.get(p.token0_address);
    const a1 = jettonByAddr.get(p.token1_address) || assetByAddr.get(p.token1_address);
    const s0 = p.token0_address === NATIVE_TON_ADDRESS ? 'TON' : (a0?.symbol || 'TKN0');
    const s1 = p.token1_address === NATIVE_TON_ADDRESS ? 'TON' : (a1?.symbol || 'TKN1');
    const tvlUsd = round(toNum(p.lp_total_supply_usd, 0), 2);
    const vol24h = round(toNum(p.volume_24h_usd, 0), 2);
    const depth10k = analyzePoolDepth({ ...p, tvl_usd: tvlUsd }, 10000);

    return {
      address: p.address,
      router_address: p.router_address,
      pair: `${s0}/${s1}`,
      token0_address: p.token0_address,
      token1_address: p.token1_address,
      token0_symbol: s0,
      token1_symbol: s1,
      tvl_usd: tvlUsd,
      volume_24h_usd: vol24h,
      apy_1d: round(toNum(p.apy_1d, 0) * 100, 2),
      apy_7d: round(toNum(p.apy_7d, 0) * 100, 2),
      lp_fee: toNum(p.lp_fee, 20),
      protocol_fee: toNum(p.protocol_fee, 10),
      is_locked: Boolean(p.is_locked),
      deprecated: Boolean(p.deprecated),
      impact_10k_bps: depth10k.estimatedImpactBps,
      turnover_24h: depth10k.turnover24h,
      depth_verdict: depth10k.verdict,
      depth_flags: depth10k.flags,
    };
  });

  const onchainVerifiedCount = jettons.filter((j) => j.audit_source === 'tonapi' || j.audit_source === 'toncenter' || j.audit_source === 'native').length;
  const mintableCount = jettons.filter((j) => j.mintable === true).length;
  const unknownMintableCount = jettons.filter((j) => j.mintable === null || j.mintable === undefined).length;
  const safeJettons = jettons.filter((j) => j.verdict === 'SAFE').length;
  const warnJettons = jettons.filter((j) => j.verdict === 'WARN').length;
  const blockJettons = jettons.filter((j) => j.verdict === 'BLOCK').length;

  return {
    schema: 'ton-omniston-ai-guard/snapshot/v1',
    generatedAt: now.toISOString(),
    sources: [
      'https://api.ston.fi/v1/assets',
      'https://api.ston.fi/v1/pools',
      'https://api.ston.fi/v1/markets',
      'https://api.ston.fi/v1/stats/dex',
      'https://tonapi.io/v2/jettons/{address}',
    ],
    dexStats: {
      totalAssetsInApi: assetList.length,
      totalPoolsInApi: poolList.length,
      totalMarketsInApi: marketPairsCount,
      dexTvlUsd: round(toNum(dexStatsResp?.stats?.tvl, pools.reduce((s, p) => s + p.tvl_usd, 0)), 2),
      dexVolume24hUsd: round(toNum(dexStatsResp?.stats?.volume_usd, pools.reduce((s, p) => s + p.volume_24h_usd, 0)), 2),
      uniqueWallets24h: toNum(dexStatsResp?.stats?.unique_wallets, 0),
      trades24h: toNum(dexStatsResp?.stats?.trades, 0),
    },
    summary: {
      trackedPools: pools.length,
      trackedPoolsTvlUsd: round(pools.reduce((s, p) => s + p.tvl_usd, 0), 2),
      trackedPoolsVolume24hUsd: round(pools.reduce((s, p) => s + p.volume_24h_usd, 0), 2),
      auditedJettons: jettons.length,
      onchainVerifiedJettons: onchainVerifiedCount,
      mintableJettons: mintableCount,
      unknownMintableJettons: unknownMintableCount,
      safeJettons,
      warnJettons,
      blockJettons,
    },
    jettons,
    pools,
  };
}

async function main() {
  const snapshot = await buildSnapshot();

  // Anti-empty-snapshot overwrite protection
  if (snapshot.pools.length < MIN_POOLS_REQUIRED || snapshot.jettons.length < MIN_JETTONS_REQUIRED) {
    console.error(
      `[refresh] ABORT: Degraded snapshot (pools=${snapshot.pools.length} < ${MIN_POOLS_REQUIRED} or jettons=${snapshot.jettons.length} < ${MIN_JETTONS_REQUIRED}). Preserving existing snapshot.`,
    );
    try {
      await readFile(OUTPUT_PATH, 'utf8');
      console.error('[refresh] Existing snapshot preserved untouched.');
    } catch {
      console.error('[refresh] No existing snapshot on disk.');
    }
    process.exit(1);
  }

  await mkdir(dirname(OUTPUT_PATH), { recursive: true });
  await writeFile(OUTPUT_PATH, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  console.log(
    `[refresh] Wrote ${OUTPUT_PATH} | pools=${snapshot.pools.length} | jettons=${snapshot.jettons.length} (onchain=${snapshot.summary.onchainVerifiedJettons}, mintable=${snapshot.summary.mintableJettons}) | DEX TVL=$${snapshot.dexStats.dexTvlUsd.toLocaleString()}`,
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error('[refresh] Fatal error:', err.message);
    process.exit(1);
  });
}
