import { createHash } from 'node:crypto';

export const NATIVE_TON_ADDRESS = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';

// Canonical institutional issuers on TON where mintable=true is expected by design
// (e.g., Tether USDt, liquid staking tokens, institutional stablecoins).
export const CANONICAL_MINTABLE_ALLOWLIST = new Set([
  'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs', // USDt (Tether USD)
  'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav', // tsTON (Tonstakers TON)
  'EQDNhy-nxYFgUqzfUzImBEP67JqsyMIcyk2S5_RwNNEYku0k', // stGRAM (Bemo liquid staking)
  'EQAIb6KmdfdDR7CN1GBqVJuP25iCnLKCvBlJ07Evuu2dzP5f', // USDe (Ethena)
  'EQDQ5UUyPHrLcQJlPAczd_fjxn8SLrlNQwolBznxCdSlfQwr', // tsUSDe (Ethena staked USDe)
  'EQA1R_LuQCLHlMgOo1S4G7Y7W1cd0FrAkbA10Zq7rddKxi9k', // XAUt0 (Tether Gold)
]);

export const DEFAULT_POLICY = Object.freeze({
  maxSlippageBps: 150,          // >150 bps triggers WARN
  hardBlockSlippageBps: 300,    // >300 bps triggers BLOCK
  warnPriceImpactBps: 100,      // >1% price impact triggers WARN
  blockPriceImpactBps: 350,     // >3.5% price impact triggers BLOCK
  warnRouteSpreadBps: 80,       // >0.8% worse than reference mid-price -> WARN
  blockRouteSpreadBps: 250,     // >2.5% worse than reference mid-price -> BLOCK
  minPoolTvlUsd: 25000,         // <$25k TVL triggers WARN
  hardMinPoolTvlUsd: 5000,      // <$5k TVL triggers BLOCK
  maxTradeToTvlRatio: 0.05,     // >5% of pool TVL triggers WARN
  blockTradeToTvlRatio: 0.15,   // >15% of pool TVL triggers BLOCK
  maxTotalFeeBps: 150,          // >1.5% combined protocol+referrer fee -> WARN
  blockTotalFeeBps: 400,        // >4% combined fee -> BLOCK
  maxQuoteAgeSec: 90,           // >90s old quote -> WARN
  blockQuoteAgeSec: 300,        // >300s old quote -> BLOCK
  minHoldersWarn: 250,          // <250 holders -> WARN
  minHoldersBlock: 30,          // <30 holders -> BLOCK
  allowUnverifiedMintable: false,
});

function toNum(v, fallback = 0) {
  if (v === null || v === undefined || v === '') return fallback;
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function round(v, decimals = 2) {
  const f = 10 ** decimals;
  return Math.round(v * f) / f;
}

function stableStringify(value, seen = new WeakSet()) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'bigint') return JSON.stringify(value.toString());
  if (t === 'number') {
    if (!Number.isFinite(value)) return 'null';
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t !== 'object') return JSON.stringify(value);
  if (seen.has(value)) throw new TypeError('Circular structure in receipt payload');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((el) => (el === undefined || typeof el === 'function' || typeof el === 'symbol' ? 'null' : stableStringify(el, seen))).join(',')}]`;
    }
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== 'function' && typeof value[k] !== 'symbol')
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k], seen)}`).join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function computeReceiptHash(payload) {
  return createHash('sha256').update(stableStringify(payload)).digest('hex');
}

/**
 * Audit a TON Jetton record (combining STON.fi asset metadata + TonAPI/TonCenter on-chain audit).
 */
export function auditJetton(asset, policyOverrides = {}) {
  const policy = { ...DEFAULT_POLICY, ...policyOverrides };
  if (!asset || typeof asset !== 'object') {
    return {
      address: null,
      symbol: 'UNKNOWN',
      riskScore: 100,
      riskTier: 'CRITICAL',
      verdict: 'BLOCK',
      flags: ['MISSING_ASSET_METADATA'],
      redlines: ['Asset metadata not found in verified registry or snapshot'],
    };
  }

  const address = asset.contract_address || asset.address || '';
  const symbol = asset.symbol || 'UNKNOWN';
  const isNativeTon = address === NATIVE_TON_ADDRESS || asset.kind === 'Ton';

  if (isNativeTon) {
    return {
      address: NATIVE_TON_ADDRESS,
      symbol: symbol || 'TON',
      displayName: asset.display_name || asset.displayName || 'Toncoin',
      verification: 'whitelist',
      mintable: false,
      hasActiveAdmin: false,
      holdersCount: null,
      priceDivergenceBps: 0,
      riskScore: 0,
      riskTier: 'LOW',
      verdict: 'SAFE',
      flags: ['NATIVE_TON'],
      redlines: [],
    };
  }

  let score = 0;
  const flags = [];
  const redlines = [];

  const blacklisted = Boolean(asset.blacklisted) || asset.verification === 'blacklist' || Boolean(asset.admin_is_scam);
  const deprecated = Boolean(asset.deprecated);
  const taxable = Boolean(asset.taxable);
  const community = Boolean(asset.community);
  const verification = asset.verification || (asset.community ? 'none' : 'unknown');
  const mintableUnknown = asset.mintable === null || asset.mintable === undefined;
  const mintable = mintableUnknown ? null : asset.mintable === true;
  const adminAddress = asset.admin_address || asset.admin?.address || null;
  const NULL_TON_ADMINS = new Set([
    NATIVE_TON_ADDRESS,
    'UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ',
  ]);
  const hasActiveAdmin = Boolean(
    adminAddress &&
    !/^(?:0:)?0{64}$/i.test(String(adminAddress).trim()) &&
    !NULL_TON_ADMINS.has(String(adminAddress).trim()),
  );
  const isCanonicalMintable = CANONICAL_MINTABLE_ALLOWLIST.has(address);
  const rawHolders = asset.holders_count !== undefined && asset.holders_count !== null
    ? Number(asset.holders_count)
    : null;
  const invalidHolders = rawHolders !== null && (!Number.isFinite(rawHolders) || rawHolders < 0);
  const holdersCount = rawHolders !== null && Number.isFinite(rawHolders) && rawHolders >= 0
    ? rawHolders
    : -1;

  const dexPrice = toNum(asset.dex_price_usd ?? asset.dex_usd_price, 0);
  const refPrice = toNum(asset.third_party_price_usd ?? asset.third_party_usd_price, 0);
  let priceDivergenceBps = 0;
  if (dexPrice > 0 && refPrice > 0) {
    priceDivergenceBps = round((Math.abs(dexPrice - refPrice) / refPrice) * 10000, 1);
  }

  if (blacklisted) {
    score += 90;
    flags.push('BLACKLISTED');
    redlines.push(`Token ${symbol} is blacklisted or flagged as scam`);
  }

  if (deprecated) {
    score += 65;
    flags.push('DEPRECATED');
    redlines.push(`Token ${symbol} is marked deprecated on STON.fi`);
  }

  if (taxable) {
    score += 25;
    flags.push('TAXABLE_TRANSFER');
  }

  if (mintableUnknown) {
    score += 15;
    flags.push('UNKNOWN_MINT_AUTHORITY');
  } else if (mintable && hasActiveAdmin) {
    if (isCanonicalMintable && verification === 'whitelist') {
      score += 8;
      flags.push('CANONICAL_MINTABLE_ISSUER');
    } else if (verification === 'whitelist') {
      score += 28;
      flags.push('MINTABLE_ACTIVE_ADMIN');
    } else {
      score += 55;
      flags.push('UNVERIFIED_MINTABLE_ADMIN');
      if (!policy.allowUnverifiedMintable) {
        redlines.push(`Unverified Jetton ${symbol} is mintable with active admin authority`);
      }
    }
  } else if (mintable) {
    score += 20;
    flags.push('MINTABLE_FLAG_TRUE');
  }

  if (verification === 'none' || (community && verification !== 'whitelist')) {
    score += 18;
    flags.push('UNVERIFIED_COMMUNITY_TOKEN');
  } else if (community && !isCanonicalMintable) {
    score += 6;
    flags.push('COMMUNITY_LISTED');
  }

  if (invalidHolders) {
    score += 20;
    flags.push('INVALID_HOLDERS_METADATA');
  } else if (holdersCount >= 0) {
    if (holdersCount < policy.minHoldersBlock) {
      score += 45;
      flags.push('EXTREME_LOW_HOLDERS');
      redlines.push(`Holder count (${holdersCount}) below hard floor (${policy.minHoldersBlock})`);
    } else if (holdersCount < policy.minHoldersWarn) {
      score += 20;
      flags.push('LOW_HOLDERS');
    }
  }

  if (priceDivergenceBps > 500) {
    score += 25;
    flags.push('ORACLE_PRICE_DIVERGENCE');
  } else if (priceDivergenceBps > 150) {
    score += 10;
    flags.push('MILD_PRICE_DIVERGENCE');
  }

  const riskScore = Math.min(100, Math.round(score));
  let verdict = 'SAFE';
  let riskTier = 'LOW';

  if (redlines.length > 0 || riskScore >= 65) {
    verdict = 'BLOCK';
    riskTier = riskScore >= 85 ? 'CRITICAL' : 'HIGH';
  } else if (riskScore >= 25) {
    verdict = 'WARN';
    riskTier = 'MEDIUM';
  }

  return {
    address,
    symbol,
    displayName: asset.display_name || asset.displayName || symbol,
    verification,
    mintable,
    hasActiveAdmin,
    holdersCount: holdersCount >= 0 ? holdersCount : null,
    priceDivergenceBps,
    riskScore,
    riskTier,
    verdict,
    flags,
    redlines,
  };
}

/**
 * Analyze a STON.fi pool's depth and constant-product price impact for a given trade USD size.
 */
export function analyzePoolDepth(pool, tradeUsd = 10000, policyOverrides = {}) {
  const policy = { ...DEFAULT_POLICY, ...policyOverrides };
  if (!pool || typeof pool !== 'object') {
    return {
      poolAddress: null,
      tvlUsd: 0,
      volume24hUsd: 0,
      feeBps: 0,
      tradeUsd: toNum(tradeUsd, 0),
      estimatedImpactBps: 10000,
      tradeToTvlRatio: 1,
      turnover24h: 0,
      verdict: 'BLOCK',
      flags: ['NO_POOL_FOUND'],
      redlines: ['No active STON.fi liquidity pool found for pair'],
    };
  }

  const tvlUsd = toNum(pool.tvl_usd ?? pool.lp_total_supply_usd, 0);
  const volume24hUsd = toNum(pool.volume_24h_usd, 0);
  const lpFeeBps = toNum(pool.lp_fee, 20); // STON.fi lp_fee is typically in bps (e.g. "20" = 0.20%)
  const protocolFeeBps = toNum(pool.protocol_fee, 10);
  const feeBps = lpFeeBps + protocolFeeBps;
  const size = Math.max(0, toNum(tradeUsd, 0));

  const flags = [];
  const redlines = [];

  if (pool.deprecated) {
    flags.push('POOL_DEPRECATED');
    redlines.push('STON.fi pool is marked deprecated');
  }

  if (pool.is_locked) {
    flags.push('POOL_LOCKED');
    redlines.push('STON.fi pool is currently locked');
  }

  if (tvlUsd <= 0) {
    flags.push('ZERO_TVL');
    redlines.push('Pool TVL is zero or unavailable');
    return {
      poolAddress: pool.address || null,
      tvlUsd: 0,
      volume24hUsd,
      feeBps,
      tradeUsd: size,
      estimatedImpactBps: 10000,
      tradeToTvlRatio: 1,
      turnover24h: 0,
      verdict: 'BLOCK',
      flags,
      redlines,
    };
  }

  // For a 50/50 constant-product AMM pool, one side's reserve value is TVL / 2.
  // Price impact = tradeSize / (reserveSide + tradeSize).
  const oneSideUsd = tvlUsd / 2;
  const estimatedImpactBps = size > 0
    ? round((size / (oneSideUsd + size)) * 10000, 1)
    : 0;
  const tradeToTvlRatio = round(size / tvlUsd, 6);
  const turnover24h = round(volume24hUsd / tvlUsd, 4);

  if (tvlUsd < policy.hardMinPoolTvlUsd) {
    flags.push('ULTRA_THIN_POOL');
    redlines.push(`Pool TVL ($${round(tvlUsd, 0)}) is below hard floor ($${policy.hardMinPoolTvlUsd})`);
  } else if (tvlUsd < policy.minPoolTvlUsd) {
    flags.push('THIN_POOL');
  }

  if (tradeToTvlRatio > policy.blockTradeToTvlRatio) {
    flags.push('EXCESSIVE_TVL_SHARE');
    redlines.push(`Trade is ${round(tradeToTvlRatio * 100, 2)}% of pool TVL (hard limit ${round(policy.blockTradeToTvlRatio * 100, 1)}%)`);
  } else if (tradeToTvlRatio > policy.maxTradeToTvlRatio) {
    flags.push('HIGH_TVL_SHARE');
  }

  if (estimatedImpactBps > policy.blockPriceImpactBps) {
    flags.push('SEVERE_PRICE_IMPACT');
    redlines.push(`Estimated AMM price impact (${estimatedImpactBps} bps) exceeds hard limit (${policy.blockPriceImpactBps} bps)`);
  } else if (estimatedImpactBps > policy.warnPriceImpactBps) {
    flags.push('ELEVATED_PRICE_IMPACT');
  }

  let verdict = 'SAFE';
  if (redlines.length > 0) verdict = 'BLOCK';
  else if (flags.length > 0) verdict = 'WARN';

  return {
    poolAddress: pool.address || null,
    tvlUsd: round(tvlUsd, 2),
    volume24hUsd: round(volume24hUsd, 2),
    feeBps,
    tradeUsd: round(size, 2),
    estimatedImpactBps,
    tradeToTvlRatio,
    turnover24h,
    verdict,
    flags,
    redlines,
  };
}

function normalizeAssetAddress(field) {
  if (!field) return '';
  if (typeof field === 'string') return field.trim();
  if (typeof field === 'object' && field.address) return String(field.address).trim();
  return '';
}

function unitsToHuman(units, decimals = 9) {
  const n = toNum(units, 0);
  if (n <= 0) return 0;
  return n / (10 ** decimals);
}

/**
 * Evaluate an @ston-fi/omniston-sdk RFQ Quote object against pre-signature risk guardrails.
 *
 * Compatible with Omniston SDK v1beta8 & legacy Quote fields:
 * {
 *   quoteId, resolverId, resolverName,
 *   bidAssetAddress: { blockchain, address } | string,
 *   askAssetAddress: { blockchain, address } | string,
 *   bidUnits, askUnits,
 *   protocolFeeUnits, protocolFeeAsset,
 *   integratorFeeUnits, integratorFeeAsset, integratorFeePips, integratorAddress,
 *   referrerFeeUnits, referrerFeeAsset, // legacy aliases
 *   quoteTimestamp, tradeStartDeadline,
 *   slippageBps (optional, or params.slippageBps)
 * }
 */
export function evaluateOmnistonQuote(quote, context = {}, policyOverrides = {}) {
  const policy = { ...DEFAULT_POLICY, ...policyOverrides };
  const nowSec = toNum(context.nowSec, Math.floor(Date.now() / 1000));
  const bidAddress = normalizeAssetAddress(quote?.bidAssetAddress ?? quote?.offerAddress);
  const askAddress = normalizeAssetAddress(quote?.askAssetAddress ?? quote?.askAddress);

  const bidAsset = context.bidAsset || null;
  const askAsset = context.askAsset || null;
  const pool = context.pool || null;

  const bidDecimals = toNum(bidAsset?.decimals ?? quote?.bidDecimals, 9);
  const askDecimals = toNum(askAsset?.decimals ?? quote?.askDecimals, 9);

  const bidHuman = quote?.bidHuman !== undefined
    ? toNum(quote.bidHuman, 0)
    : unitsToHuman(quote?.bidUnits, bidDecimals);
  const askHuman = quote?.askHuman !== undefined
    ? toNum(quote.askHuman, 0)
    : unitsToHuman(quote?.askUnits, askDecimals);

  const bidPriceUsd = toNum(
    quote?.bidPriceUsd ?? bidAsset?.dex_price_usd ?? bidAsset?.third_party_price_usd,
    0,
  );
  const askPriceUsd = toNum(
    quote?.askPriceUsd ?? askAsset?.dex_price_usd ?? askAsset?.third_party_price_usd,
    0,
  );

  const tradeUsd = quote?.tradeUsd !== undefined
    ? toNum(quote.tradeUsd, 0)
    : (bidHuman > 0 && bidPriceUsd > 0 ? bidHuman * bidPriceUsd : 0);

  const expectedAskUsd = askHuman > 0 && askPriceUsd > 0 ? askHuman * askPriceUsd : 0;

  // Route spread bps: how much worse the quote is vs reference mid-price (>0 means worse for trader)
  const hasExplicitSpread =
    quote?.routeSpreadBps !== undefined &&
    quote?.routeSpreadBps !== null &&
    quote?.routeSpreadBps !== '' &&
    Number.isFinite(Number(quote.routeSpreadBps));
  const canVerifySpread = hasExplicitSpread || (tradeUsd > 0 && expectedAskUsd > 0);
  let routeSpreadBps = null;
  if (hasExplicitSpread) {
    routeSpreadBps = round(Number(quote.routeSpreadBps), 1);
  } else if (tradeUsd > 0 && expectedAskUsd > 0) {
    routeSpreadBps = round(((tradeUsd - expectedAskUsd) / tradeUsd) * 10000, 1);
  }

  const slippageBps = round(
    toNum(quote?.slippageBps ?? quote?.params?.slippageBps ?? context.slippageBps, 100),
    1,
  );

  // Protocol + integrator/referrer fee bps (Omniston v1beta8 integratorFeeUnits / integratorFeePips + legacy referrerFeeUnits)
  // Denominates each fee against its matching quote leg to prevent cross-decimal inversion.
  const askUnitsNum = Math.max(0, toNum(quote?.askUnits, 0));
  const bidUnitsNum = Math.max(0, toNum(quote?.bidUnits, 0));
  const protoFeeUnits = Math.max(0, toNum(quote?.protocolFeeUnits ?? quote?.protocol_fee_units, 0));
  const intFeeUnits = Math.max(
    0,
    toNum(
      quote?.integratorFeeUnits ??
        quote?.integrator_fee_units ??
        quote?.referrerFeeUnits ??
        quote?.referrer_fee_units,
      0,
    ),
  );
  const intFeePips = Math.max(
    0,
    toNum(
      quote?.integratorFeePips ??
        quote?.integrator_fee_pips ??
        quote?.settlementParams?.integratorFeePips ??
        quote?.settlement_params?.integrator_fee_pips ??
        quote?.params?.integratorFeePips,
      0,
    ),
  );
  const protoAssetAddr = normalizeAssetAddress(quote?.protocolFeeAsset ?? quote?.protocol_fee_asset);
  const intAssetAddr = normalizeAssetAddress(
    quote?.integratorFeeAsset ??
      quote?.integrator_fee_asset ??
      quote?.referrerFeeAsset ??
      quote?.referrer_fee_asset,
  );

  let unverifiedFeeDenom = false;
  const feeRatio = (units, feeAddr) => {
    if (units <= 0) return 0;
    if (feeAddr && feeAddr === bidAddress) {
      if (bidUnitsNum > 0) return units / bidUnitsNum;
      unverifiedFeeDenom = true;
      return 0;
    }
    if (!feeAddr || feeAddr === askAddress) {
      const denom = askUnitsNum > 0 ? askUnitsNum : bidUnitsNum;
      if (denom > 0) return units / denom;
      unverifiedFeeDenom = true;
      return 0;
    }
    unverifiedFeeDenom = true;
    return 0;
  };

  const protoFeeBps = feeRatio(protoFeeUnits, protoAssetAddr) * 10000;
  const intFeeBpsFromUnits = feeRatio(intFeeUnits, intAssetAddr) * 10000;
  const intFeeBpsFromPips = intFeePips / 100; // Omniston v1beta8: 1 pip = 0.0001% = 0.01 bps
  const intFeeBps = intFeeUnits > 0 ? intFeeBpsFromUnits : (intFeePips > 0 ? intFeeBpsFromPips : 0);
  const totalFeeBps = round(protoFeeBps + intFeeBps, 1);

  const effectiveBidAsset = bidAsset || (bidAddress === NATIVE_TON_ADDRESS
    ? { contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton' }
    : null);
  const effectiveAskAsset = askAsset || (askAddress === NATIVE_TON_ADDRESS
    ? { contract_address: NATIVE_TON_ADDRESS, symbol: 'TON', kind: 'Ton' }
    : null);

  const bidAudit = effectiveBidAsset ? auditJetton(effectiveBidAsset, policy) : null;
  const askAudit = effectiveAskAsset ? auditJetton(effectiveAskAsset, policy) : null;
  const poolAudit = pool ? analyzePoolDepth(pool, tradeUsd, policy) : null;

  const checks = [];
  const reasons = [];

  const addCheck = (id, status, value, threshold, detail) => {
    checks.push({ id, status, value, threshold, detail });
    if (status !== 'SAFE') reasons.push(`[${status}] ${detail}`);
  };

  // 1. Quote structure & amounts
  if (!bidAddress || !askAddress || bidAddress === askAddress) {
    addCheck('QUOTE_PAIR', 'BLOCK', `${bidAddress}->${askAddress}`, 'distinct non-empty addresses', 'Invalid or identical bid/ask asset addresses');
  } else if (bidHuman <= 0 || askHuman <= 0) {
    addCheck('QUOTE_AMOUNTS', 'BLOCK', { bidHuman, askHuman }, '> 0', 'Quote bidUnits and askUnits must be strictly positive');
  } else {
    addCheck('QUOTE_AMOUNTS', 'SAFE', { bidHuman: round(bidHuman, 6), askHuman: round(askHuman, 6) }, '> 0', 'Quote amounts valid');
  }

  // 2. Slippage hard ceiling
  if (slippageBps > policy.hardBlockSlippageBps) {
    addCheck('SLIPPAGE_CAP', 'BLOCK', slippageBps, `<= ${policy.hardBlockSlippageBps} bps`, `Slippage ${slippageBps} bps exceeds hard block ceiling (${policy.hardBlockSlippageBps} bps)`);
  } else if (slippageBps > policy.maxSlippageBps) {
    addCheck('SLIPPAGE_CAP', 'WARN', slippageBps, `<= ${policy.maxSlippageBps} bps`, `Slippage ${slippageBps} bps exceeds recommended cap (${policy.maxSlippageBps} bps)`);
  } else {
    addCheck('SLIPPAGE_CAP', 'SAFE', slippageBps, `<= ${policy.maxSlippageBps} bps`, `Slippage ${slippageBps} bps within policy`);
  }

  // 3. Route spread vs reference mid-price (fail-closed when prices are unavailable)
  if (!canVerifySpread) {
    addCheck(
      'ROUTE_SPREAD',
      'WARN',
      null,
      'reference USD price required',
      'Cannot verify mid-price route spread without both bid and ask reference USD prices',
    );
  } else if (routeSpreadBps > policy.blockRouteSpreadBps) {
    addCheck('ROUTE_SPREAD', 'BLOCK', routeSpreadBps, `<= ${policy.blockRouteSpreadBps} bps`, `Quoted route spread (${routeSpreadBps} bps worse than mid) exceeds block limit (${policy.blockRouteSpreadBps} bps)`);
  } else if (routeSpreadBps > policy.warnRouteSpreadBps) {
    addCheck('ROUTE_SPREAD', 'WARN', routeSpreadBps, `<= ${policy.warnRouteSpreadBps} bps`, `Quoted route spread (${routeSpreadBps} bps worse than mid) exceeds warn threshold (${policy.warnRouteSpreadBps} bps)`);
  } else {
    addCheck('ROUTE_SPREAD', 'SAFE', routeSpreadBps, `<= ${policy.warnRouteSpreadBps} bps`, `Route spread ${routeSpreadBps} bps within normal bounds`);
  }

  // 4. Quote freshness & deadline
  const quoteTs = toNum(quote?.quoteTimestamp, 0);
  const deadlineTs = toNum(quote?.tradeStartDeadline, 0);
  if (deadlineTs > 0 && deadlineTs <= nowSec) {
    addCheck('QUOTE_DEADLINE', 'BLOCK', deadlineTs, `> ${nowSec}`, `Quote tradeStartDeadline (${deadlineTs}) has already expired`);
  } else if (quoteTs > 0) {
    const ageSec = Math.max(0, nowSec - quoteTs);
    if (ageSec > policy.blockQuoteAgeSec) {
      addCheck('QUOTE_FRESHNESS', 'BLOCK', ageSec, `<= ${policy.blockQuoteAgeSec}s`, `Quote is stale (${ageSec}s old > ${policy.blockQuoteAgeSec}s hard limit)`);
    } else if (ageSec > policy.maxQuoteAgeSec) {
      addCheck('QUOTE_FRESHNESS', 'WARN', ageSec, `<= ${policy.maxQuoteAgeSec}s`, `Quote age (${ageSec}s) exceeds recommended freshness (${policy.maxQuoteAgeSec}s)`);
    } else {
      addCheck('QUOTE_FRESHNESS', 'SAFE', ageSec, `<= ${policy.maxQuoteAgeSec}s`, `Quote is fresh (${ageSec}s old)`);
    }
  }

  // 5. Combined protocol + integrator/referrer fee
  if (totalFeeBps > policy.blockTotalFeeBps) {
    addCheck('FEE_BURDEN', 'BLOCK', totalFeeBps, `<= ${policy.blockTotalFeeBps} bps`, `Combined protocol+integrator fee (${totalFeeBps} bps) exceeds hard cap (${policy.blockTotalFeeBps} bps)`);
  } else if (unverifiedFeeDenom) {
    addCheck('FEE_BURDEN', 'WARN', totalFeeBps, 'fee asset must match bid or ask leg', 'Fee asset does not match bid/ask asset or quote units missing; fee burden unverified');
  } else if (totalFeeBps > policy.maxTotalFeeBps) {
    addCheck('FEE_BURDEN', 'WARN', totalFeeBps, `<= ${policy.maxTotalFeeBps} bps`, `Combined protocol+integrator fee (${totalFeeBps} bps) is elevated`);
  } else {
    addCheck('FEE_BURDEN', 'SAFE', totalFeeBps, `<= ${policy.maxTotalFeeBps} bps`, `Fee burden ${totalFeeBps} bps within policy`);
  }

  // 6. Bid & Ask Jetton audits (fail-closed for unknown/off-snapshot Jettons)
  if (bidAudit) {
    addCheck(
      'BID_JETTON_RISK',
      bidAudit.verdict,
      bidAudit.riskScore,
      '< 25 SAFE / < 65 WARN',
      `Bid token ${bidAudit.symbol}: score ${bidAudit.riskScore}/100 (${bidAudit.flags.join(', ') || 'CLEAN'})`,
    );
  } else {
    addCheck(
      'BID_JETTON_RISK',
      'BLOCK',
      null,
      'verified metadata',
      `Bid asset ${bidAddress || 'unknown'} not in verified snapshot; run live on-chain lookup before signing`,
    );
  }
  if (askAudit) {
    addCheck(
      'ASK_JETTON_RISK',
      askAudit.verdict,
      askAudit.riskScore,
      '< 25 SAFE / < 65 WARN',
      `Ask token ${askAudit.symbol}: score ${askAudit.riskScore}/100 (${askAudit.flags.join(', ') || 'CLEAN'})`,
    );
  } else {
    addCheck(
      'ASK_JETTON_RISK',
      'BLOCK',
      null,
      'verified metadata',
      `Ask asset ${askAddress || 'unknown'} not in verified snapshot; run live on-chain lookup before signing`,
    );
  }

  // 7. Underlying STON.fi pool depth & AMM price impact (fail-closed WARN when no direct pool)
  if (poolAudit) {
    addCheck(
      'POOL_DEPTH_IMPACT',
      poolAudit.verdict,
      { tvlUsd: poolAudit.tvlUsd, estimatedImpactBps: poolAudit.estimatedImpactBps },
      `impact <= ${policy.warnPriceImpactBps} bps, TVL >= $${policy.minPoolTvlUsd}`,
      `Pool TVL $${poolAudit.tvlUsd}, est. impact ${poolAudit.estimatedImpactBps} bps (${poolAudit.flags.join(', ') || 'DEEP'})`,
    );
  } else {
    addCheck(
      'POOL_DEPTH_IMPACT',
      'WARN',
      null,
      `direct pool TVL >= $${policy.minPoolTvlUsd}`,
      'No direct STON.fi liquidity pool in snapshot; multi-hop or off-pool RFQ depth unverified',
    );
  }

  const hasBlock = checks.some((c) => c.status === 'BLOCK');
  const hasWarn = checks.some((c) => c.status === 'WARN');
  const verdict = hasBlock ? 'BLOCK' : hasWarn ? 'WARN' : 'SAFE';

  const metrics = {
    tradeUsd: round(tradeUsd, 2),
    expectedAskUsd: round(expectedAskUsd, 2),
    routeSpreadBps,
    slippageBps,
    totalFeeBps,
    estimatedPoolImpactBps: poolAudit ? poolAudit.estimatedImpactBps : null,
    poolTvlUsd: poolAudit ? poolAudit.tvlUsd : null,
  };

  const receiptBody = {
    schema: 'ton-omniston-ai-guard/receipt/v1',
    quoteId: quote?.quoteId || null,
    resolverName: quote?.resolverName || quote?.resolverId || 'unknown',
    bidAddress,
    askAddress,
    verdict,
    metrics,
    checks,
    evaluatedAtSec: nowSec,
  };

  return {
    verdict,
    allowSignature: verdict === 'SAFE',
    requiresHumanOverride: verdict === 'WARN',
    reasons,
    metrics,
    checks,
    bidAudit,
    askAudit,
    poolAudit,
    receipt: {
      ...receiptBody,
      receiptHash: computeReceiptHash(receiptBody),
    },
  };
}

/**
 * Helper to resolve a token by symbol (case-insensitive) or contract address from a snapshot.
 */
export function findAssetInSnapshot(snapshot, query) {
  if (!snapshot || !query) return null;
  const q = String(query).trim();
  const qLower = q.toLowerCase();
  const list = snapshot.jettons || [];

  // Exact address match first
  const byAddr = list.find((a) => (a.contract_address || '').toLowerCase() === qLower);
  if (byAddr) return byAddr;

  // Exact symbol match (highest priority / TVL first)
  const bySym = list.find((a) => (a.symbol || '').toLowerCase() === qLower);
  if (bySym) return bySym;

  // Common aliases for USDT / TON
  if (qLower === 'usdt' || qLower === 'usd₮') {
    return list.find((a) => a.contract_address === 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs') || null;
  }
  if (qLower === 'ton' || qLower === 'toncoin') {
    return list.find((a) => a.contract_address === NATIVE_TON_ADDRESS) || null;
  }

  return null;
}

/**
 * Find best matching STON.fi pool(s) for a pair of token addresses in a snapshot.
 */
export function findPoolsForPair(snapshot, addrA, addrB) {
  if (!snapshot || !Array.isArray(snapshot.pools)) return [];
  const a = String(addrA || '').toLowerCase();
  const b = String(addrB || '').toLowerCase();
  return snapshot.pools
    .filter((p) => {
      const t0 = String(p.token0_address || '').toLowerCase();
      const t1 = String(p.token1_address || '').toLowerCase();
      return (t0 === a && t1 === b) || (t0 === b && t1 === a);
    })
    .sort((x, y) => toNum(y.tvl_usd, 0) - toNum(x.tvl_usd, 0));
}

/**
 * End-to-end pre-swap redline check using the live snapshot.
 */
export function checkSwapRedlines(params, snapshot, policyOverrides = {}) {
  const offerAsset = findAssetInSnapshot(snapshot, params.offerToken || params.bidAssetAddress);
  const askAsset = findAssetInSnapshot(snapshot, params.askToken || params.askAssetAddress);
  const amountUsd = toNum(params.amountUsd, 1000);
  const slippageBps = toNum(params.slippageBps, 100);

  if (!offerAsset || !askAsset) {
    const missing = [!offerAsset ? params.offerToken : null, !askAsset ? params.askToken : null].filter(Boolean);
    return {
      verdict: 'BLOCK',
      allowSignature: false,
      reasons: [`[BLOCK] Token(s) not found in audited snapshot: ${missing.join(', ')}`],
      offerAsset: offerAsset || null,
      askAsset: askAsset || null,
      matchedPool: null,
    };
  }

  const pools = findPoolsForPair(snapshot, offerAsset.contract_address, askAsset.contract_address);
  const bestPool = pools[0] || null;

  const bidPrice = toNum(offerAsset.dex_price_usd ?? offerAsset.third_party_price_usd, 0);
  const askPrice = toNum(askAsset.dex_price_usd ?? askAsset.third_party_price_usd, 0);
  const bidHuman = bidPrice > 0 ? amountUsd / bidPrice : 0;

  // Estimate expected output after AMM impact + fee if no custom quote provided
  const poolEval = bestPool ? analyzePoolDepth(bestPool, amountUsd, policyOverrides) : null;
  const impliedDragBps = params.routeSpreadBps !== undefined
    ? toNum(params.routeSpreadBps, 0)
    : (poolEval ? poolEval.estimatedImpactBps + poolEval.feeBps : 0);

  const askHuman = askPrice > 0
    ? (amountUsd * Math.max(0, 1 - impliedDragBps / 10000)) / askPrice
    : 0;

  const syntheticQuote = {
    quoteId: params.quoteId || `sim-${offerAsset.symbol}-${askAsset.symbol}-${Math.round(amountUsd)}`,
    resolverName: params.resolverName || 'STON.fi Direct / Omniston Sim',
    bidAssetAddress: { blockchain: 607, address: offerAsset.contract_address },
    askAssetAddress: { blockchain: 607, address: askAsset.contract_address },
    bidHuman,
    askHuman,
    bidPriceUsd: bidPrice,
    askPriceUsd: askPrice,
    tradeUsd: amountUsd,
    routeSpreadBps: round(impliedDragBps, 1),
    slippageBps,
    quoteTimestamp: params.quoteTimestamp ?? Math.floor(Date.now() / 1000),
    tradeStartDeadline: params.tradeStartDeadline ?? Math.floor(Date.now() / 1000) + 120,
  };

  return evaluateOmnistonQuote(
    syntheticQuote,
    { bidAsset: offerAsset, askAsset, pool: bestPool, nowSec: params.nowSec },
    policyOverrides,
  );
}
