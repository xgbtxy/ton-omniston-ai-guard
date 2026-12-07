import { CANONICAL_MINTABLE_ALLOWLIST, NATIVE_TON_ADDRESS, auditJetton, computeReceiptHash, findAssetInSnapshot, findPoolsForPair, analyzePoolDepth } from './guard.mjs';

export const SWAP_COFFEE_ROUTE_URL = 'https://backend.swap.coffee/v1/route';
export const SWAP_COFFEE_TOKENS_URL = 'https://tokens.swap.coffee/api/v3/jettons';
export const STONFI_SIMULATE_URL = 'https://api.ston.fi/v1/swap/simulate';
export const SWAP_COFFEE_NATIVE_RAW = '0:0000000000000000000000000000000000000000000000000000000000000000';

export const INPUT_BOUNDS = Object.freeze({
  MAX_INPUT_AMOUNT: 1e15,
  MAX_SLIPPAGE_BPS: 10000,
  MAX_DECIMALS: 18,
  MAX_ROUTE_SPLITS: 20,
  MAX_ROUTE_HOPS_HARD_CAP: 8,
  MAX_ROUTE_NODES: 64,
  MAX_LABELS: 64,
  MAX_STRING_LEN: 160,
  MAX_HTTP_RESPONSE_BYTES: 2 * 1024 * 1024,
});

export const DEFAULT_CROSS_POLICY = Object.freeze({
  cautionSpreadDeltaPct: 1.0,     // >1.0% (100 bps) venue output divergence -> CAUTION
  blockSpreadDeltaPct: 3.5,       // >3.5% (350 bps) venue output divergence -> BLOCK
  cautionPriceImpactPct: 1.0,     // >1.0% adverse price impact -> CAUTION
  blockPriceImpactPct: 3.5,       // >3.5% adverse price impact -> BLOCK
  cautionSlippageBps: 150,        // >150 bps slippage tolerance -> CAUTION
  blockSlippageBps: 300,          // >300 bps slippage tolerance -> BLOCK
  cautionMaxHops: 2,              // >2 sequential hops -> CAUTION
  blockMaxHops: 4,                // >4 sequential hops -> BLOCK
  cautionMaxSplits: 3,            // >3 parallel split legs -> CAUTION
  blockMaxSplits: 6,              // >6 parallel split legs -> BLOCK
  cautionTrustScoreMin: 60,       // TokensDB trust_score < 60 -> CAUTION
  blockTrustScoreMin: 25,         // TokensDB trust_score < 25 -> BLOCK
  minHoldersCaution: 250,         // <250 holders -> CAUTION
  minHoldersBlock: 30,            // <30 holders -> BLOCK
  minTokenTvlUsdCaution: 25000,   // <$25k token TVL -> CAUTION
  minTokenTvlUsdBlock: 5000,      // <$5k token TVL -> BLOCK
  cautionFeePct: 1.5,             // >1.5% (150 bps) venue protocol/integrator fee -> CAUTION
  blockFeePct: 4.0,               // >4.0% (400 bps) venue protocol/integrator fee -> BLOCK
  maxQuoteAgeSec: 90,             // >90s Omniston RFQ quote age -> CAUTION
  blockQuoteAgeSec: 300,          // >300s Omniston RFQ quote age -> BLOCK
  maxInputMismatchRatio: 0.001,   // >0.1% quote inputAmount mismatch vs request -> BLOCK
  allowUnverifiedMintable: false, // Unverified mintable Jetton -> BLOCK
  strictDualVenue: false,         // If true, single-venue degradation -> BLOCK instead of CAUTION
});

const MALICIOUS_LABEL_RE = /\b(honeypot|scam|rug|rugpull|exploit|drainer|phishing|malicious|fake|blacklist|blacklisted|freeze|frozen)\b/i;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function round(v, decimals = 4) {
  const f = 10 ** decimals;
  return Math.round(v * f) / f;
}

/**
 * Strictly parse a finite number without coercing booleans, empty strings, arrays, NaN, or Infinity.
 * Returns { ok: true, value: number } or { ok: false, reason: string }.
 */
export function parseStrictFinite(raw, fieldName = 'value') {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw)) {
      return { ok: false, reason: `${fieldName} must be a finite number (got ${String(raw)})` };
    }
    return { ok: true, value: Object.is(raw, -0) ? 0 : raw };
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed || !/^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(trimmed)) {
      return { ok: false, reason: `${fieldName} has invalid numeric string "${trimmed.slice(0, 32)}"` };
    }
    const num = Number(trimmed);
    if (!Number.isFinite(num)) {
      return { ok: false, reason: `${fieldName} overflowed finite bounds` };
    }
    return { ok: true, value: Object.is(num, -0) ? 0 : num };
  }
  return { ok: false, reason: `${fieldName} must be a finite number (got ${typeof raw})` };
}

function crc16Ccitt(bytes) {
  let crc = 0;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 8;
    for (let j = 0; j < 8; j++) {
      crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

/**
 * Convert TON friendly (EQ.../UQ...) or raw (0:hex) address into canonical lowercase key for comparison.
 * Never throws; returns trimmed string if not a 36-byte friendly TON address.
 */
export function normalizeTonAddressKey(addr) {
  if (typeof addr !== 'string') return '';
  const trimmed = addr.trim();
  if (!trimmed) return '';
  const lower = trimmed.toLowerCase();
  if (lower === 'native' || lower === 'ton' || lower === 'toncoin' || lower === SWAP_COFFEE_NATIVE_RAW) {
    return SWAP_COFFEE_NATIVE_RAW;
  }
  if (/^-?\d+:[0-9a-f]{64}$/i.test(trimmed)) {
    return lower;
  }
  if (/^[A-Za-z0-9_-]{48}$/.test(trimmed) || /^[A-Za-z0-9+/]{48}$/.test(trimmed)) {
    try {
      const b64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const buf = Buffer.from(b64, 'base64');
      if (buf.length === 36) {
        const expectedCrc = crc16Ccitt(buf.subarray(0, 34));
        const actualCrc = (buf[34] << 8) | buf[35];
        if (expectedCrc === actualCrc) {
          const workchain = buf[1] === 0xff ? -1 : buf[1];
          const hashHex = buf.subarray(2, 34).toString('hex').toLowerCase();
          return `${workchain}:${hashHex}`;
        }
      }
    } catch {
      // Fall through to raw trimmed string
    }
  }
  return trimmed;
}

const CANONICAL_MINTABLE_RAW_KEYS = new Set(
  [...CANONICAL_MINTABLE_ALLOWLIST].map((a) => normalizeTonAddressKey(a)),
);

export function isNativeTonAddress(addr) {
  return normalizeTonAddressKey(addr) === SWAP_COFFEE_NATIVE_RAW;
}

export function isNullTonAdmin(addr) {
  if (!addr || typeof addr !== 'string') return true;
  const trimmed = addr.trim();
  if (!trimmed) return true;
  if (/^(?:0:)?0{64}$/i.test(trimmed)) return true;
  return normalizeTonAddressKey(trimmed) === SWAP_COFFEE_NATIVE_RAW;
}

/**
 * Convert human decimal token amount into exact integer atomic units string (BigInt-exact, zero IEEE-754 toFixed drift).
 */
export function humanToAtomicUnits(amount, decimals = 9) {
  const parsed = parseStrictFinite(amount, 'amount');
  if (!parsed.ok || parsed.value <= 0) {
    throw new RangeError(`Invalid positive amount for atomic conversion: ${parsed.reason || amount}`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > INPUT_BOUNDS.MAX_DECIMALS) {
    throw new RangeError(`Decimals must be an integer in [0, ${INPUT_BOUNDS.MAX_DECIMALS}]`);
  }
  const rawStr = typeof amount === 'string' ? amount.trim().replace(/^\+/, '') : String(parsed.value);
  const [mantissa, expPart = '0'] = rawStr.split(/e/i);
  const exp = Number(expPart);
  if (!Number.isInteger(exp) || Math.abs(exp) > 100) {
    throw new RangeError(`Exponent out of supported atomic conversion range: ${rawStr}`);
  }
  const [whole = '0', frac = ''] = mantissa.split('.');
  const digits = `${whole}${frac}`;
  if (!/^\d+$/.test(digits)) {
    throw new RangeError(`Malformed decimal digits for atomic conversion: ${rawStr}`);
  }
  const shift = decimals + exp - frac.length;
  let scaledDigits;
  if (shift >= 0) {
    scaledDigits = `${digits}${'0'.repeat(shift)}`;
  } else {
    const cut = digits.length + shift;
    scaledDigits = cut > 0 ? digits.slice(0, cut) : '0';
  }
  const combined = scaledDigits.replace(/^0+/, '') || '0';
  if (combined === '0') {
    throw new RangeError('Amount rounds down to 0 atomic units');
  }
  return BigInt(combined).toString();
}

/**
 * Convert integer atomic units (string or finite number) to human token number via BigInt slicing to prevent 10**18 float drift.
 */
export function atomicUnitsToNumber(rawUnits, decimals = 9) {
  if (typeof rawUnits === 'string' && /^\s*\+?\d+\s*$/.test(rawUnits)) {
    const clean = rawUnits.trim().replace(/^\+/, '').replace(/^0+/, '') || '0';
    if (clean === '0') return { ok: false, reason: 'atomic units must be > 0' };
    if (decimals === 0) {
      const n = Number(clean);
      return Number.isFinite(n) && n > 0 ? { ok: true, value: n } : { ok: false, reason: 'atomic units overflowed finite number' };
    }
    const padded = clean.padStart(decimals + 1, '0');
    const intPart = padded.slice(0, padded.length - decimals);
    const fracPart = padded.slice(padded.length - decimals);
    const n = Number(`${intPart}.${fracPart}`);
    return Number.isFinite(n) && n > 0 ? { ok: true, value: n } : { ok: false, reason: 'atomic units out of finite bounds' };
  }
  const p = parseStrictFinite(rawUnits, 'atomicUnits');
  if (!p.ok || p.value <= 0) return { ok: false, reason: p.reason || 'atomic units must be > 0' };
  const val = p.value / (10 ** decimals);
  return Number.isFinite(val) && val > 0 ? { ok: true, value: val } : { ok: false, reason: 'scaled atomic units out of bounds' };
}

export function sanitizePolicyOverrides(overrides) {
  const violations = [];
  const clean = {};
  if (overrides === undefined || overrides === null) {
    return { policy: { ...DEFAULT_CROSS_POLICY }, violations };
  }
  if (typeof overrides !== 'object' || Array.isArray(overrides)) {
    violations.push('policyOverrides must be a plain object');
    return { policy: { ...DEFAULT_CROSS_POLICY }, violations };
  }
  for (const key of Object.keys(overrides)) {
    if (FORBIDDEN_KEYS.has(key)) {
      violations.push(`Forbidden prototype key "${key}" in policyOverrides`);
      continue;
    }
    if (!(key in DEFAULT_CROSS_POLICY)) continue;
    const defaultVal = DEFAULT_CROSS_POLICY[key];
    const rawVal = overrides[key];
    if (typeof defaultVal === 'boolean') {
      if (typeof rawVal !== 'boolean') {
        violations.push(`Policy "${key}" must be boolean`);
      } else {
        clean[key] = rawVal;
      }
    } else if (typeof defaultVal === 'number') {
      const parsed = parseStrictFinite(rawVal, `policy.${key}`);
      if (!parsed.ok || parsed.value < 0) {
        violations.push(`Policy "${key}" must be a finite non-negative number`);
      } else {
        clean[key] = parsed.value;
      }
    }
  }
  return {
    policy: { ...DEFAULT_CROSS_POLICY, ...clean },
    violations,
  };
}

function validateSafeTokenIdentifier(val, fieldName) {
  if (typeof val !== 'string') {
    return `${fieldName} must be a non-empty string`;
  }
  const trimmed = val.trim();
  if (!trimmed) return `${fieldName} cannot be empty`;
  if (trimmed.length > INPUT_BOUNDS.MAX_STRING_LEN) {
    return `${fieldName} exceeds max length (${INPUT_BOUNDS.MAX_STRING_LEN})`;
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return `${fieldName} contains control characters`;
  }
  return null;
}

/**
 * Strictly validate user/CLI/MCP swap comparison request parameters. Throws TypeError/RangeError on failure.
 */
export function assertValidSwapRequest(params) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new TypeError('Swap comparison parameters must be a plain object');
  }
  const inErr = validateSafeTokenIdentifier(params.inputToken, 'inputToken');
  if (inErr) throw new RangeError(inErr);
  const outErr = validateSafeTokenIdentifier(params.outputToken, 'outputToken');
  if (outErr) throw new RangeError(outErr);

  if (normalizeTonAddressKey(params.inputToken) === normalizeTonAddressKey(params.outputToken)) {
    throw new RangeError('inputToken and outputToken must be distinct assets');
  }

  const amt = parseStrictFinite(params.inputAmount, 'inputAmount');
  if (!amt.ok || amt.value <= 0 || amt.value > INPUT_BOUNDS.MAX_INPUT_AMOUNT) {
    throw new RangeError(
      `inputAmount must be a finite number in (0, ${INPUT_BOUNDS.MAX_INPUT_AMOUNT}] (${amt.reason || amt.value})`,
    );
  }

  if (params.slippageBps !== undefined) {
    const slip = parseStrictFinite(params.slippageBps, 'slippageBps');
    if (!slip.ok || slip.value < 0 || slip.value > INPUT_BOUNDS.MAX_SLIPPAGE_BPS) {
      throw new RangeError(
        `slippageBps must be a finite number in [0, ${INPUT_BOUNDS.MAX_SLIPPAGE_BPS}] (${slip.reason || slip.value})`,
      );
    }
  }
}

/**
 * Safely traverse swap.coffee `paths` DAG with cycle detection and strict split/hop/node caps.
 */
export function analyzeSwapCoffeePaths(paths) {
  const violations = [];
  if (!Array.isArray(paths)) {
    violations.push('swap.coffee paths must be an array');
    return {
      splitCount: 0,
      maxHops: 0,
      totalLegs: 0,
      dexes: [],
      allFulfilled: false,
      blacklistedIntermediates: [],
      unverifiedIntermediates: [],
      violations,
    };
  }
  if (paths.length === 0) {
    violations.push('swap.coffee paths array is empty (no executable route)');
    return {
      splitCount: 0,
      maxHops: 0,
      totalLegs: 0,
      dexes: [],
      allFulfilled: false,
      blacklistedIntermediates: [],
      unverifiedIntermediates: [],
      violations,
    };
  }
  if (paths.length > INPUT_BOUNDS.MAX_ROUTE_SPLITS) {
    violations.push(`swap.coffee paths length (${paths.length}) exceeds MAX_ROUTE_SPLITS (${INPUT_BOUNDS.MAX_ROUTE_SPLITS})`);
    return {
      splitCount: paths.length,
      maxHops: 0,
      totalLegs: 0,
      dexes: [],
      allFulfilled: false,
      blacklistedIntermediates: [],
      unverifiedIntermediates: [],
      violations,
    };
  }

  let maxHops = 0;
  let totalLegs = 0;
  let allFulfilled = true;
  const dexSet = new Set();
  const blacklistedIntermediates = new Set();
  const unverifiedIntermediates = new Set();
  const activeAncestors = new WeakSet();

  const inspectIntermediateToken = (tok) => {
    if (!tok || typeof tok !== 'object') return;
    const rawAddr = typeof tok.address === 'object' ? String(tok.address?.address || '') : String(tok.address || '');
    if (rawAddr && isNativeTonAddress(rawAddr)) return;
    const meta = tok.metadata && typeof tok.metadata === 'object' ? tok.metadata : tok;
    const sym = String(meta.symbol || rawAddr || 'INTERMEDIATE').trim().slice(0, 32);
    if (sym.toUpperCase() === 'GRAM' && (!rawAddr || isNativeTonAddress(rawAddr))) return;
    const verif = String(meta.verification || '').trim().toUpperCase();
    const isBlacklisted = verif === 'BLACKLISTED' || verif === 'BLACKLIST' || meta.blacklisted === true || tok.blacklisted === true;
    if (isBlacklisted) {
      blacklistedIntermediates.add(sym);
      return;
    }
    if ((verif && verif !== 'WHITELISTED' && verif !== 'WHITELIST') || meta.listed === false) {
      unverifiedIntermediates.add(`${sym}(${verif || 'UNLISTED'})`);
    }
  };

  const visit = (node, depth) => {
    if (!node || typeof node !== 'object' || Array.isArray(node)) {
      violations.push('Route leg must be a plain object');
      return;
    }
    if (activeAncestors.has(node)) {
      violations.push('Circular reference detected in swap.coffee route paths');
      return;
    }
    if (depth > INPUT_BOUNDS.MAX_ROUTE_HOPS_HARD_CAP) {
      violations.push(`Route hop depth (${depth}) exceeds hard cap (${INPUT_BOUNDS.MAX_ROUTE_HOPS_HARD_CAP})`);
      return;
    }
    totalLegs += 1;
    if (totalLegs > INPUT_BOUNDS.MAX_ROUTE_NODES) {
      violations.push(`Total route nodes (${totalLegs}) exceeds MAX_ROUTE_NODES (${INPUT_BOUNDS.MAX_ROUTE_NODES})`);
      return;
    }

    if (depth > maxHops) maxHops = depth;
    if (typeof node.dex === 'string' && node.dex.trim()) {
      dexSet.add(node.dex.trim().slice(0, 48));
    }

    // Fail-closed leg execution verification: every leg must carry a plain `swap` object with explicit `result`
    if (!node.swap || typeof node.swap !== 'object' || Array.isArray(node.swap)) {
      allFulfilled = false;
      violations.push('Route leg missing swap execution metadata');
    } else {
      const swapResult = typeof node.swap.result === 'string' ? node.swap.result.trim() : '';
      if (!swapResult) {
        allFulfilled = false;
        violations.push('Route leg missing swap.result fulfillment status');
      } else if (swapResult !== 'fully_fulfilled') {
        allFulfilled = false;
      }
      if (node.swap.input_amount !== undefined) {
        const legIn = parseStrictFinite(node.swap.input_amount, 'leg.swap.input_amount');
        if (!legIn.ok || legIn.value < 0 || (swapResult === 'fully_fulfilled' && legIn.value <= 0)) {
          violations.push(legIn.reason || 'Non-positive leg input_amount on fulfilled swap');
        }
      }
      if (node.swap.output_amount !== undefined) {
        const legOut = parseStrictFinite(node.swap.output_amount, 'leg.swap.output_amount');
        if (!legOut.ok || legOut.value < 0 || (swapResult === 'fully_fulfilled' && legOut.value <= 0)) {
          violations.push(legOut.reason || 'Non-positive leg output_amount on fulfilled swap');
        }
      }
    }

    const hasNext = Array.isArray(node.next) && node.next.length > 0;
    if (depth > 1 && node.input_token) {
      inspectIntermediateToken(node.input_token);
    }
    if (hasNext && node.output_token) {
      inspectIntermediateToken(node.output_token);
    }

    if (node.next !== undefined && node.next !== null) {
      if (!Array.isArray(node.next)) {
        violations.push('Route node.next must be an array');
        return;
      }
      if (node.next.length > INPUT_BOUNDS.MAX_ROUTE_SPLITS) {
        violations.push(`Nested next fanout (${node.next.length}) exceeds MAX_ROUTE_SPLITS (${INPUT_BOUNDS.MAX_ROUTE_SPLITS})`);
        return;
      }
      activeAncestors.add(node);
      try {
        for (const child of node.next) {
          visit(child, depth + 1);
          if (violations.length > 0 && totalLegs > INPUT_BOUNDS.MAX_ROUTE_NODES) break;
        }
      } finally {
        activeAncestors.delete(node);
      }
    }
  };

  for (const rootLeg of paths) {
    visit(rootLeg, 1);
    if (violations.length > 0 && totalLegs > INPUT_BOUNDS.MAX_ROUTE_NODES) break;
  }

  return {
    splitCount: paths.length,
    maxHops,
    totalLegs,
    dexes: [...dexSet].sort(),
    allFulfilled,
    blacklistedIntermediates: [...blacklistedIntermediates].sort(),
    unverifiedIntermediates: [...unverifiedIntermediates].sort(),
    violations,
  };
}

/**
 * Audit a TON Jetton combining swap.coffee TokensDB v3 metadata + optional STON.fi/TonAPI snapshot metadata.
 * Verdict is strictly ALLOW / CAUTION / BLOCK.
 */
export function auditTokensDbJetton(tokenMeta, fallbackAsset = null, policyOverrides = {}) {
  const { policy, violations: policyViolations } = sanitizePolicyOverrides(policyOverrides);
  if (policyViolations.length > 0) {
    return {
      address: null,
      symbol: 'UNKNOWN',
      verification: 'UNKNOWN',
      trustScore: null,
      mintable: null,
      hasActiveAdmin: false,
      holdersCount: null,
      tvlUsd: null,
      verdict: 'BLOCK',
      flags: ['INVALID_POLICY'],
      redlines: policyViolations,
    };
  }

  if (!tokenMeta && !fallbackAsset) {
    return {
      address: null,
      symbol: 'UNKNOWN',
      verification: 'UNKNOWN',
      trustScore: null,
      mintable: null,
      hasActiveAdmin: false,
      holdersCount: null,
      tvlUsd: null,
      verdict: 'BLOCK',
      flags: ['MISSING_TOKEN_METADATA'],
      redlines: ['Token metadata unavailable from both swap.coffee TokensDB and verified snapshot'],
    };
  }

  const rawAddress = String(
    tokenMeta?.address ||
    fallbackAsset?.contract_address ||
    fallbackAsset?.address ||
    '',
  ).trim();

  if (isNativeTonAddress(rawAddress) || fallbackAsset?.kind === 'Ton') {
    return {
      address: NATIVE_TON_ADDRESS,
      symbol: 'TON',
      verification: 'WHITELISTED',
      trustScore: 100,
      mintable: false,
      hasActiveAdmin: false,
      holdersCount: null,
      tvlUsd: tokenMeta?.market_stats?.tvl_usd ?? fallbackAsset?.aggregate_pool_tvl_usd ?? null,
      verdict: 'ALLOW',
      flags: ['NATIVE_TON'],
      redlines: [],
    };
  }

  const flags = [];
  const redlines = [];
  let cautionTriggered = false;

  const symbol = String(tokenMeta?.symbol || fallbackAsset?.symbol || 'UNKNOWN').slice(0, 32);
  const rawVerif = String(
    tokenMeta?.verification ||
    fallbackAsset?.verification ||
    (fallbackAsset?.community ? 'COMMUNITY' : 'UNKNOWN'),
  ).toUpperCase();

  const verification = rawVerif === 'WHITELIST' ? 'WHITELISTED'
    : rawVerif === 'BLACKLIST' ? 'BLACKLISTED'
    : rawVerif === 'NONE' ? 'UNKNOWN'
    : rawVerif;

  const blacklisted = (
    verification === 'BLACKLISTED' ||
    Boolean(tokenMeta?.blacklisted) ||
    Boolean(fallbackAsset?.blacklisted) ||
    Boolean(fallbackAsset?.admin_is_scam)
  );
  const honeypot = Boolean(tokenMeta?.honeypot || fallbackAsset?.honeypot);
  const deprecated = Boolean(tokenMeta?.deprecated || fallbackAsset?.deprecated);
  const taxable = Boolean(tokenMeta?.taxable || fallbackAsset?.taxable);

  const rawMintable = tokenMeta?.mintable !== undefined && tokenMeta?.mintable !== null
    ? tokenMeta.mintable
    : (fallbackAsset?.mintable !== undefined && fallbackAsset?.mintable !== null ? fallbackAsset.mintable : null);
  if (rawMintable !== null && typeof rawMintable !== 'boolean') {
    flags.push('INVALID_MINTABLE_FLAG');
    redlines.push(`Invalid non-boolean mintable metadata for ${symbol}`);
  }
  const mintable = typeof rawMintable === 'boolean' ? rawMintable : null;

  const adminRaw = tokenMeta?.admin_address ?? fallbackAsset?.admin_address ?? fallbackAsset?.admin?.address ?? null;
  // If TokensDB marks mintable=true and admin_address wasn't explicitly burned/zeroed in fallback, treat mint authority as active unless proven null
  const adminExplicitlyNull = adminRaw !== null && isNullTonAdmin(String(adminRaw));
  const hasActiveAdmin = adminRaw !== null ? !adminExplicitlyNull : mintable === true;

  const canonicalKey = normalizeTonAddressKey(rawAddress || fallbackAsset?.contract_address || '');
  const isCanonicalIssuer = CANONICAL_MINTABLE_RAW_KEYS.has(canonicalKey);

  // Validate labels array bounds & check malicious tags
  const rawLabels = tokenMeta?.labels ?? [];
  if (!Array.isArray(rawLabels) || rawLabels.length > INPUT_BOUNDS.MAX_LABELS) {
    flags.push('OVERSIZE_LABELS_ARRAY');
    redlines.push(`Token labels metadata invalid or exceeds MAX_LABELS (${INPUT_BOUNDS.MAX_LABELS})`);
  } else {
    for (const item of rawLabels) {
      const labelText = typeof item === 'string'
        ? item
        : String(item?.label || item?.name || item?.type || '');
      if (MALICIOUS_LABEL_RE.test(labelText)) {
        flags.push('MALICIOUS_TOKEN_LABEL');
        redlines.push(`Token ${symbol} carries security risk label "${labelText.slice(0, 40)}"`);
      }
    }
  }

  if (blacklisted) {
    flags.push('BLACKLISTED');
    redlines.push(`Token ${symbol} is blacklisted or flagged as scam`);
  }
  if (honeypot) {
    flags.push('HONEYPOT_FLAG');
    redlines.push(`Token ${symbol} is flagged as a honeypot / non-sellable contract`);
  }
  if (deprecated) {
    flags.push('DEPRECATED');
    redlines.push(`Token ${symbol} is marked deprecated`);
  }

  // Trust score validation
  let trustScore = null;
  const rawTrust = tokenMeta?.market_stats?.trust_score ?? tokenMeta?.trust_score;
  if (rawTrust !== undefined && rawTrust !== null) {
    const parsedTrust = parseStrictFinite(rawTrust, 'trust_score');
    if (!parsedTrust.ok || parsedTrust.value < 0 || parsedTrust.value > 100) {
      flags.push('INVALID_TRUST_SCORE');
      redlines.push(`Invalid TokensDB trust_score for ${symbol}`);
    } else {
      trustScore = parsedTrust.value;
      if (trustScore < policy.blockTrustScoreMin) {
        flags.push('CRITICAL_LOW_TRUST_SCORE');
        redlines.push(`TokensDB trust_score (${trustScore}/100) is below hard floor (${policy.blockTrustScoreMin})`);
      } else if (trustScore < policy.cautionTrustScoreMin) {
        flags.push('LOW_TRUST_SCORE');
        cautionTriggered = true;
      }
    }
  }

  // Holders count validation
  let holdersCount = null;
  const rawHolders = tokenMeta?.market_stats?.holders_count ?? fallbackAsset?.holders_count;
  if (rawHolders !== undefined && rawHolders !== null) {
    const parsedHolders = parseStrictFinite(rawHolders, 'holders_count');
    if (!parsedHolders.ok || parsedHolders.value < 0) {
      flags.push('INVALID_HOLDERS_COUNT');
      redlines.push(`Invalid holders_count metadata for ${symbol}`);
    } else {
      holdersCount = Math.floor(parsedHolders.value);
      if (holdersCount < policy.minHoldersBlock) {
        flags.push('EXTREME_LOW_HOLDERS');
        redlines.push(`Holder count (${holdersCount}) is below hard floor (${policy.minHoldersBlock})`);
      } else if (holdersCount < policy.minHoldersCaution) {
        flags.push('LOW_HOLDERS');
        cautionTriggered = true;
      }
    }
  }

  // TVL check from TokensDB or snapshot
  let tvlUsd = null;
  const rawTvl = tokenMeta?.market_stats?.tvl_usd ?? fallbackAsset?.aggregate_pool_tvl_usd;
  if (rawTvl !== undefined && rawTvl !== null) {
    const parsedTvl = parseStrictFinite(rawTvl, 'tvl_usd');
    if (!parsedTvl.ok || parsedTvl.value < 0) {
      flags.push('INVALID_TOKEN_TVL');
      redlines.push(`Invalid token TVL metadata for ${symbol}`);
    } else {
      tvlUsd = round(parsedTvl.value, 2);
      if (tvlUsd < policy.minTokenTvlUsdBlock) {
        flags.push('ULTRA_LOW_TOKEN_TVL');
        redlines.push(`Token aggregate TVL ($${tvlUsd}) is below hard floor ($${policy.minTokenTvlUsdBlock})`);
      } else if (tvlUsd < policy.minTokenTvlUsdCaution) {
        flags.push('LOW_TOKEN_TVL');
        cautionTriggered = true;
      }
    }
  }

  // Missing market telemetry guard (fail-closed to CAUTION when market_stats is null/empty with no snapshot fallback)
  if (trustScore === null && holdersCount === null && tvlUsd === null) {
    flags.push('MISSING_MARKET_STATS');
    cautionTriggered = true;
  }

  // Verification & Mint/Admin authority
  const isWhitelisted = verification === 'WHITELISTED';
  if (!isWhitelisted) {
    flags.push(`UNVERIFIED_${verification}`);
    cautionTriggered = true;
  }

  if (mintable === null) {
    flags.push('UNKNOWN_MINT_AUTHORITY');
    cautionTriggered = true;
  } else if (mintable && hasActiveAdmin) {
    if (isCanonicalIssuer && isWhitelisted) {
      flags.push('CANONICAL_MINTABLE_ISSUER');
    } else if (isWhitelisted) {
      flags.push('WHITELISTED_MINTABLE_ADMIN');
      cautionTriggered = true;
    } else {
      flags.push('UNVERIFIED_MINTABLE_ADMIN');
      if (!policy.allowUnverifiedMintable) {
        redlines.push(`Unverified Jetton ${symbol} (${verification}) retains active mintable authority`);
      } else {
        cautionTriggered = true;
      }
    }
  } else if (mintable) {
    flags.push('MINTABLE_METADATA_TRUE');
    if (!isWhitelisted) cautionTriggered = true;
  }

  if (taxable) {
    flags.push('TAXABLE_JETTON');
    cautionTriggered = true;
  }

  // Incorporate snapshot auditJetton redlines if fallbackAsset has additional flags (e.g. severe oracle divergence)
  if (fallbackAsset) {
    const baseAudit = auditJetton(fallbackAsset);
    if (baseAudit.flags.includes('ORACLE_PRICE_DIVERGENCE')) {
      flags.push('ORACLE_PRICE_DIVERGENCE');
      cautionTriggered = true;
    }
  }

  const verdict = redlines.length > 0 ? 'BLOCK' : cautionTriggered ? 'CAUTION' : 'ALLOW';

  return {
    address: fallbackAsset?.contract_address || rawAddress || null,
    symbol,
    verification,
    trustScore,
    mintable,
    hasActiveAdmin,
    holdersCount,
    tvlUsd,
    verdict,
    flags,
    redlines,
  };
}

/**
 * Normalize an Omniston RFQ Quote or STON.fi `/v1/swap/simulate` response into uniform metrics.
 */
export function normalizeStonfiQuote(quote, inputDecimals = 9, outputDecimals = 9) {
  if (!quote || typeof quote !== 'object' || Array.isArray(quote)) {
    return { valid: false, error: 'STON.fi / Omniston quote missing or not an object' };
  }

  // Case A: Normalized or Omniston SDK Quote (`askHuman` / `askUnits` / `outputAmount`)
  let inputAmount = null;
  let outputAmount = null;
  let priceImpactPct = 0;
  let priceImpactKnown = false;
  let feePct = 0;
  let recommendedGasTon = 0.3;
  let routeHops = 1;
  let quoteTimestamp = null;
  let tradeStartDeadline = null;
  let rawBidUnitsNum = 0;
  let rawAskUnitsNum = 0;
  let venueLabel = quote.resolverName || 'STON.fi Omniston RFQ';

  if (quote.outputAmount !== undefined || quote.askHuman !== undefined) {
    const outP = parseStrictFinite(quote.outputAmount ?? quote.askHuman, 'stonfi.outputAmount');
    if (!outP.ok || outP.value <= 0) return { valid: false, error: outP.reason || 'stonfi outputAmount must be > 0' };
    outputAmount = outP.value;

    if (quote.inputAmount !== undefined || quote.bidHuman !== undefined) {
      const inP = parseStrictFinite(quote.inputAmount ?? quote.bidHuman, 'stonfi.inputAmount');
      if (!inP.ok || inP.value <= 0) return { valid: false, error: inP.reason || 'stonfi inputAmount must be > 0' };
      inputAmount = inP.value;
    }
  } else if (quote.ask_units !== undefined || quote.askUnits !== undefined) {
    const askField = quote.ask_units ?? quote.askUnits;
    const askRaw = parseStrictFinite(askField, 'stonfi.askUnits');
    if (!askRaw.ok || askRaw.value <= 0) return { valid: false, error: askRaw.reason || 'stonfi askUnits must be > 0' };
    rawAskUnitsNum = askRaw.value;
    const askConv = atomicUnitsToNumber(askField, outputDecimals);
    if (!askConv.ok) return { valid: false, error: askConv.reason };
    outputAmount = askConv.value;

    if (quote.offer_units !== undefined || quote.bidUnits !== undefined) {
      const bidField = quote.offer_units ?? quote.bidUnits;
      const bidRaw = parseStrictFinite(bidField, 'stonfi.bidUnits');
      if (!bidRaw.ok || bidRaw.value <= 0) return { valid: false, error: bidRaw.reason || 'stonfi bidUnits must be > 0' };
      rawBidUnitsNum = bidRaw.value;
      const bidConv = atomicUnitsToNumber(bidField, inputDecimals);
      if (!bidConv.ok) return { valid: false, error: bidConv.reason };
      inputAmount = bidConv.value;
    }
    if (quote.offer_units !== undefined && !quote.resolverName) {
      const major = quote.router?.major_version ? ` v${quote.router.major_version}` : '';
      venueLabel = `STON.fi Router${major}`;
    }
  } else {
    return { valid: false, error: 'STON.fi quote lacks askUnits / ask_units / outputAmount' };
  }

  const roundedOut = round(outputAmount, 8);
  if (!(roundedOut > 0)) {
    return { valid: false, error: 'stonfi outputAmount rounds down to 0 at 1e-8 precision' };
  }
  const roundedIn = inputAmount !== null ? round(inputAmount, 8) : null;
  if (roundedIn !== null && !(roundedIn > 0)) {
    return { valid: false, error: 'stonfi inputAmount rounds down to 0 at 1e-8 precision' };
  }

  // Price impact extraction (accept null as unpriced, accept |price_impact| > 1 so policy check BLOCKs severe impact)
  if (quote.priceImpactPct !== undefined && quote.priceImpactPct !== null) {
    const pi = parseStrictFinite(quote.priceImpactPct, 'stonfi.priceImpactPct');
    if (!pi.ok || pi.value < 0) {
      return { valid: false, error: pi.reason || 'stonfi.priceImpactPct must be >= 0' };
    }
    priceImpactPct = pi.value;
    priceImpactKnown = true;
  } else if (quote.price_impact !== undefined && quote.price_impact !== null) {
    // STON.fi /v1/swap/simulate returns fractional string e.g. "0.001579" = 0.1579%
    const pi = parseStrictFinite(quote.price_impact, 'stonfi.price_impact');
    if (!pi.ok) {
      return { valid: false, error: pi.reason || 'Invalid stonfi.price_impact' };
    }
    priceImpactPct = Math.abs(pi.value) * 100;
    priceImpactKnown = true;
  }

  // Cross-decimal fee extraction (STON.fi fee_percent + Omniston legacy & v1beta8 integratorFeeUnits / integratorFeePips)
  if (quote.fee_percent !== undefined && quote.fee_percent !== null) {
    const fp = parseStrictFinite(quote.fee_percent, 'stonfi.fee_percent');
    if (!fp.ok || fp.value < 0 || fp.value > 1) {
      return { valid: false, error: fp.reason || 'stonfi.fee_percent out of [0, 1] bounds' };
    }
    feePct = fp.value * 100;
  } else {
    const bidAddrKey = normalizeTonAddressKey(
      typeof quote.bidAssetAddress === 'object' ? quote.bidAssetAddress?.address : (quote.bidAssetAddress || quote.offer_address || ''),
    );
    const askAddrKey = normalizeTonAddressKey(
      typeof quote.askAssetAddress === 'object' ? quote.askAssetAddress?.address : (quote.askAssetAddress || quote.ask_address || ''),
    );

    const resolveLegFeePct = (unitsVal, assetVal, label) => {
      if (unitsVal === undefined || unitsVal === null) return { ok: true, pct: 0 };
      const u = parseStrictFinite(unitsVal, label);
      if (!u.ok || u.value < 0) return { ok: false, error: u.reason || `Negative ${label}` };
      if (u.value === 0) return { ok: true, pct: 0 };
      const feeKey = normalizeTonAddressKey(typeof assetVal === 'object' ? assetVal?.address : (assetVal || ''));
      if (feeKey && bidAddrKey && feeKey === bidAddrKey) {
        return rawBidUnitsNum > 0
          ? { ok: true, pct: (u.value / rawBidUnitsNum) * 100 }
          : { ok: false, error: `${label} denominated in bid asset requires bidUnits` };
      }
      if (!feeKey || !askAddrKey || feeKey === askAddrKey) {
        return rawAskUnitsNum > 0
          ? { ok: true, pct: (u.value / rawAskUnitsNum) * 100 }
          : { ok: false, error: `${label} requires askUnits` };
      }
      return { ok: false, error: `${label} uses unverified third-party fee asset` };
    };

    const pf = resolveLegFeePct(quote.protocolFeeUnits, quote.protocolFeeAsset, 'protocolFeeUnits');
    if (!pf.ok) return { valid: false, error: pf.error };
    const rf = resolveLegFeePct(quote.referrerFeeUnits, quote.referrerFeeAsset, 'referrerFeeUnits');
    if (!rf.ok) return { valid: false, error: rf.error };
    const inf = resolveLegFeePct(quote.integratorFeeUnits, quote.integratorFeeAsset, 'integratorFeeUnits');
    if (!inf.ok) return { valid: false, error: inf.error };

    let pipsPct = 0;
    if (quote.integratorFeePips !== undefined && quote.integratorFeePips !== null) {
      const pips = parseStrictFinite(quote.integratorFeePips, 'integratorFeePips');
      if (!pips.ok || pips.value < 0 || pips.value > 1000000) {
        return { valid: false, error: pips.reason || 'integratorFeePips out of [0, 1000000] bounds' };
      }
      pipsPct = pips.value / 10000; // 10,000 pips = 100 bps = 1%
    }
    feePct = pf.pct + rf.pct + inf.pct + pipsPct;
  }

  if (quote.quoteTimestamp !== undefined && quote.quoteTimestamp !== null) {
    const qt = parseStrictFinite(quote.quoteTimestamp, 'stonfi.quoteTimestamp');
    if (!qt.ok || qt.value <= 0) return { valid: false, error: qt.reason || 'Invalid stonfi.quoteTimestamp' };
    quoteTimestamp = Math.floor(qt.value);
  }
  if (quote.tradeStartDeadline !== undefined && quote.tradeStartDeadline !== null) {
    const td = parseStrictFinite(quote.tradeStartDeadline, 'stonfi.tradeStartDeadline');
    if (!td.ok || td.value <= 0) return { valid: false, error: td.reason || 'Invalid stonfi.tradeStartDeadline' };
    tradeStartDeadline = Math.floor(td.value);
  }

  if (quote.gas_params?.gas_budget || quote.gas_params?.forward_gas) {
    const g = parseStrictFinite(quote.gas_params.gas_budget ?? quote.gas_params.forward_gas, 'gas_budget');
    if (g.ok && g.value >= 0) {
      recommendedGasTon = round(g.value / 1e9, 4);
    }
  } else if (quote.recommendedGasTon !== undefined && quote.recommendedGasTon !== null) {
    const g = parseStrictFinite(quote.recommendedGasTon, 'stonfi.recommendedGasTon');
    if (!g.ok || g.value < 0 || g.value > 100) return { valid: false, error: 'stonfi.recommendedGasTon out of bounds' };
    recommendedGasTon = g.value;
  }

  if (quote.routeHops !== undefined && quote.routeHops !== null) {
    const rh = parseStrictFinite(quote.routeHops, 'stonfi.routeHops');
    if (!rh.ok || !Number.isInteger(rh.value) || rh.value < 1 || rh.value > INPUT_BOUNDS.MAX_ROUTE_HOPS_HARD_CAP) {
      return { valid: false, error: 'stonfi.routeHops out of integer bounds' };
    }
    routeHops = rh.value;
  }

  return {
    valid: true,
    venueName: venueLabel,
    quoteId: quote.quoteId ? String(quote.quoteId).slice(0, 80) : null,
    poolAddress: quote.pool_address ? String(quote.pool_address).slice(0, 80) : null,
    inputAmount: roundedIn,
    outputAmount: roundedOut,
    priceImpactPct: round(priceImpactPct, 4),
    priceImpactKnown,
    feePct: round(feePct, 4),
    routeHops,
    recommendedGasTon: round(recommendedGasTon, 4),
    quoteTimestamp,
    tradeStartDeadline,
  };
}

/**
 * Normalize a `POST https://backend.swap.coffee/v1/route` response into uniform metrics.
 */
export function normalizeSwapCoffeeRoute(route) {
  if (!route || typeof route !== 'object' || Array.isArray(route)) {
    return { valid: false, error: 'swap.coffee route missing or not an object' };
  }

  const outP = parseStrictFinite(route.output_amount ?? route.outputAmount, 'swapCoffee.output_amount');
  if (!outP.ok || outP.value <= 0) {
    return { valid: false, error: outP.reason || 'swap.coffee output_amount must be > 0' };
  }
  const inP = parseStrictFinite(route.input_amount ?? route.inputAmount, 'swapCoffee.input_amount');
  if (!inP.ok || inP.value <= 0) {
    return { valid: false, error: inP.reason || 'swap.coffee input_amount must be > 0' };
  }

  const roundedIn = round(inP.value, 8);
  const roundedOut = round(outP.value, 8);
  if (!(roundedIn > 0) || !(roundedOut > 0)) {
    return { valid: false, error: 'swap.coffee input/output amount rounds down to 0 at 1e-8 precision' };
  }

  let inputUsd = null;
  let outputUsd = null;
  if (route.input_usd !== undefined && route.input_usd !== null) {
    const iu = parseStrictFinite(route.input_usd, 'swapCoffee.input_usd');
    if (!iu.ok || iu.value < 0) return { valid: false, error: iu.reason || 'Invalid swapCoffee.input_usd' };
    inputUsd = round(iu.value, 4);
  }
  if (route.output_usd !== undefined && route.output_usd !== null) {
    const ou = parseStrictFinite(route.output_usd, 'swapCoffee.output_usd');
    if (!ou.ok || ou.value < 0) return { valid: false, error: ou.reason || 'Invalid swapCoffee.output_usd' };
    outputUsd = round(ou.value, 4);
  }

  let adverseImpactPct = 0;
  let priceImpactKnown = false;
  if (route.priceImpactPct !== undefined && route.priceImpactPct !== null) {
    const pi = parseStrictFinite(route.priceImpactPct, 'swapCoffee.priceImpactPct');
    if (!pi.ok || pi.value < 0) {
      return { valid: false, error: pi.reason || 'swapCoffee.priceImpactPct must be >= 0' };
    }
    adverseImpactPct = pi.value;
    priceImpactKnown = true;
  } else if (route.price_impact !== undefined && route.price_impact !== null) {
    // swap.coffee /v1/route returns signed fractional impact: (output_usd - input_usd) / input_usd
    // e.g. -0.00565 means 0.565% adverse price impact; positive means favorable arb; <-1 on illiquid pools is >100% impact.
    const pi = parseStrictFinite(route.price_impact, 'swapCoffee.price_impact');
    if (!pi.ok) {
      return { valid: false, error: pi.reason || 'Invalid swapCoffee.price_impact' };
    }
    adverseImpactPct = pi.value < 0 ? Math.abs(pi.value) * 100 : 0;
    priceImpactKnown = true;
  } else if (inputUsd !== null && inputUsd > 0 && outputUsd !== null) {
    const derived = (outputUsd - inputUsd) / inputUsd;
    adverseImpactPct = derived < 0 ? Math.abs(derived) * 100 : 0;
    priceImpactKnown = true;
  }

  let recommendedGasTon = 0.3;
  if ((route.recommended_gas !== undefined && route.recommended_gas !== null) ||
      (route.recommendedGasTon !== undefined && route.recommendedGasTon !== null)) {
    const rawGas = route.recommended_gas !== undefined && route.recommended_gas !== null
      ? route.recommended_gas
      : route.recommendedGasTon;
    const g = parseStrictFinite(rawGas, 'swapCoffee.recommended_gas');
    if (!g.ok || g.value < 0 || g.value > 100) {
      return { valid: false, error: g.reason || 'swapCoffee.recommended_gas out of [0, 100] bounds' };
    }
    recommendedGasTon = g.value;
  }

  const pathAnalysis = analyzeSwapCoffeePaths(route.paths ?? []);
  if (pathAnalysis.violations.length > 0) {
    return {
      valid: false,
      error: pathAnalysis.violations.join('; '),
      pathAnalysis,
    };
  }

  return {
    valid: true,
    venueName: 'swap.coffee Aggregator',
    inputAmount: roundedIn,
    outputAmount: roundedOut,
    inputUsd,
    outputUsd,
    priceImpactPct: round(adverseImpactPct, 4),
    priceImpactKnown,
    recommendedGasTon: round(recommendedGasTon, 4),
    splitCount: pathAnalysis.splitCount,
    maxHops: pathAnalysis.maxHops,
    totalLegs: pathAnalysis.totalLegs,
    dexes: pathAnalysis.dexes,
    allFulfilled: pathAnalysis.allFulfilled,
    blacklistedIntermediates: pathAnalysis.blacklistedIntermediates,
    unverifiedIntermediates: pathAnalysis.unverifiedIntermediates,
  };
}

/**
 * Core deterministic pre-signature cross-aggregator evaluator (STON.fi Omniston vs swap.coffee).
 * Returns { verdict: 'ALLOW' | 'CAUTION' | 'BLOCK', allowSignature, recommendedVenue, metrics, checks, receipt }.
 */
export function evaluateAggregatorComparison(input, policyOverrides = {}) {
  const { policy, violations: policyViolations } = sanitizePolicyOverrides(policyOverrides);
  const inputViolations = [...policyViolations];

  let nowSec = Math.floor(Date.now() / 1000);
  if (input && typeof input === 'object' && input.nowSec !== undefined) {
    const ns = parseStrictFinite(input.nowSec, 'nowSec');
    if (!ns.ok || ns.value <= 0) {
      inputViolations.push(ns.reason || 'nowSec must be positive finite timestamp');
    } else {
      nowSec = Math.floor(ns.value);
    }
  }

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    inputViolations.push('Comparison input must be a plain object');
  }

  const rawInToken = typeof input?.inputToken === 'string' ? input.inputToken.trim() : '';
  const rawOutToken = typeof input?.outputToken === 'string' ? input.outputToken.trim() : '';
  const inTokenErr = validateSafeTokenIdentifier(input?.inputToken, 'inputToken');
  const outTokenErr = validateSafeTokenIdentifier(input?.outputToken, 'outputToken');
  if (inTokenErr) inputViolations.push(inTokenErr);
  if (outTokenErr) inputViolations.push(outTokenErr);
  if (!inTokenErr && !outTokenErr && normalizeTonAddressKey(rawInToken) === normalizeTonAddressKey(rawOutToken)) {
    inputViolations.push('inputToken and outputToken must be distinct');
  }

  let inputAmount = 0;
  const amtParsed = parseStrictFinite(input?.inputAmount, 'inputAmount');
  if (!amtParsed.ok || amtParsed.value <= 0 || amtParsed.value > INPUT_BOUNDS.MAX_INPUT_AMOUNT) {
    inputViolations.push(
      amtParsed.reason || `inputAmount must be in (0, ${INPUT_BOUNDS.MAX_INPUT_AMOUNT}]`,
    );
  } else {
    inputAmount = round(amtParsed.value, 8);
  }

  let slippageBps = 100;
  if (input?.slippageBps !== undefined) {
    const slipParsed = parseStrictFinite(input.slippageBps, 'slippageBps');
    if (!slipParsed.ok || slipParsed.value < 0 || slipParsed.value > INPUT_BOUNDS.MAX_SLIPPAGE_BPS) {
      inputViolations.push(
        slipParsed.reason || `slippageBps must be in [0, ${INPUT_BOUNDS.MAX_SLIPPAGE_BPS}]`,
      );
    } else {
      slippageBps = round(slipParsed.value, 2);
    }
  }

  const inputDecimals = Number.isInteger(input?.inputDecimals) ? input.inputDecimals : 9;
  const outputDecimals = Number.isInteger(input?.outputDecimals) ? input.outputDecimals : 9;
  if (inputDecimals < 0 || inputDecimals > INPUT_BOUNDS.MAX_DECIMALS || outputDecimals < 0 || outputDecimals > INPUT_BOUNDS.MAX_DECIMALS) {
    inputViolations.push(`Token decimals must be integers in [0, ${INPUT_BOUNDS.MAX_DECIMALS}]`);
  }

  // Normalize venue quotes if provided (distinguish omitted/null upstream vs malformed payload!)
  const hasStonfiPayload = input?.stonfiQuote !== undefined && input?.stonfiQuote !== null;
  const hasCoffeePayload = input?.swapCoffeeRoute !== undefined && input?.swapCoffeeRoute !== null;

  const stonfiNorm = hasStonfiPayload
    ? normalizeStonfiQuote(input.stonfiQuote, inputDecimals, outputDecimals)
    : { valid: false, omitted: true };
  const coffeeNorm = hasCoffeePayload
    ? normalizeSwapCoffeeRoute(input.swapCoffeeRoute)
    : { valid: false, omitted: true };

  if (hasStonfiPayload && !stonfiNorm.valid) {
    inputViolations.push(`Malformed stonfiQuote: ${stonfiNorm.error}`);
  }
  if (hasCoffeePayload && !coffeeNorm.valid) {
    inputViolations.push(`Malformed swapCoffeeRoute: ${coffeeNorm.error}`);
  }

  // Verify venue quote inputAmount matches requested inputAmount within tolerance (prevents stale/wrong-decimal quote replay)
  if (inputAmount > 0) {
    if (stonfiNorm.valid && stonfiNorm.inputAmount !== null) {
      const diffRatio = Math.abs(stonfiNorm.inputAmount - inputAmount) / inputAmount;
      if (diffRatio > policy.maxInputMismatchRatio) {
        inputViolations.push(
          `stonfiQuote inputAmount (${stonfiNorm.inputAmount}) mismatches requested inputAmount (${inputAmount})`,
        );
      }
    }
    if (coffeeNorm.valid && coffeeNorm.inputAmount !== null) {
      const diffRatio = Math.abs(coffeeNorm.inputAmount - inputAmount) / inputAmount;
      if (diffRatio > policy.maxInputMismatchRatio) {
        inputViolations.push(
          `swapCoffeeRoute input_amount (${coffeeNorm.inputAmount}) mismatches requested inputAmount (${inputAmount})`,
        );
      }
    }
  }

  const checks = [];
  const reasons = [];
  const addCheck = (id, status, value, threshold, detail) => {
    checks.push({ id, status, value, threshold, detail });
    if (status !== 'ALLOW') reasons.push(`[${status}] ${detail}`);
  };

  // 1. Strict Input & Schema Bounds Check
  if (inputViolations.length > 0) {
    addCheck(
      'INPUT_BOUNDS',
      'BLOCK',
      inputViolations.length,
      '0 violations',
      `Input/quote schema violation: ${inputViolations.join('; ')}`,
    );
  } else {
    addCheck('INPUT_BOUNDS', 'ALLOW', 0, '0 violations', 'All numeric, string, and array bounds verified');
  }

  // 2. Max-Slippage Ceiling Check
  if (inputViolations.length === 0) {
    if (slippageBps > policy.blockSlippageBps) {
      addCheck(
        'SLIPPAGE_CEILING',
        'BLOCK',
        slippageBps,
        `<= ${policy.blockSlippageBps} bps`,
        `Slippage tolerance (${slippageBps} bps) exceeds hard ceiling (${policy.blockSlippageBps} bps)`,
      );
    } else if (slippageBps > policy.cautionSlippageBps) {
      addCheck(
        'SLIPPAGE_CEILING',
        'CAUTION',
        slippageBps,
        `<= ${policy.cautionSlippageBps} bps`,
        `Slippage tolerance (${slippageBps} bps) exceeds standard cap (${policy.cautionSlippageBps} bps)`,
      );
    } else {
      addCheck(
        'SLIPPAGE_CEILING',
        'ALLOW',
        slippageBps,
        `<= ${policy.cautionSlippageBps} bps`,
        `Slippage tolerance (${slippageBps} bps) within safe ceiling`,
      );
    }
  }

  // 3. Venue Availability & Cross-Quote Spread Delta
  let spreadDeltaPct = null;
  let spreadDeltaBps = null;
  let recommendedVenue = null;
  let outputAdvantagePct = 0;

  if (stonfiNorm.valid && coffeeNorm.valid) {
    addCheck('VENUE_AVAILABILITY', 'ALLOW', 2, '2 venues', 'Both STON.fi Omniston and swap.coffee quotes verified');

    const sOut = stonfiNorm.outputAmount;
    const cOut = coffeeNorm.outputAmount;
    const maxOut = Math.max(sOut, cOut);
    const minOut = Math.min(sOut, cOut);
    spreadDeltaPct = maxOut > 0 ? round(((maxOut - minOut) / maxOut) * 100, 4) : 0;
    spreadDeltaBps = round(spreadDeltaPct * 100, 2);
    outputAdvantagePct = minOut > 0 ? round(((maxOut - minOut) / minOut) * 100, 4) : 0;
    recommendedVenue = sOut >= cOut ? 'stonfi' : 'swap.coffee';

    if (spreadDeltaPct > policy.blockSpreadDeltaPct) {
      addCheck(
        'CROSS_QUOTE_SPREAD',
        'BLOCK',
        spreadDeltaPct,
        `<= ${policy.blockSpreadDeltaPct}%`,
        `Cross-aggregator spread delta (${spreadDeltaPct}% / ${spreadDeltaBps} bps) exceeds hard divergence block (${policy.blockSpreadDeltaPct}%)`,
      );
    } else if (spreadDeltaPct > policy.cautionSpreadDeltaPct) {
      addCheck(
        'CROSS_QUOTE_SPREAD',
        'CAUTION',
        spreadDeltaPct,
        `<= ${policy.cautionSpreadDeltaPct}%`,
        `Cross-aggregator spread delta (${spreadDeltaPct}% / ${spreadDeltaBps} bps) exceeds caution threshold (${policy.cautionSpreadDeltaPct}%); ${recommendedVenue} leads`,
      );
    } else {
      addCheck(
        'CROSS_QUOTE_SPREAD',
        'ALLOW',
        spreadDeltaPct,
        `<= ${policy.cautionSpreadDeltaPct}%`,
        `Tight cross-aggregator consensus (${spreadDeltaPct}% / ${spreadDeltaBps} bps delta; ${recommendedVenue} optimal)`,
      );
    }
  } else if (stonfiNorm.valid || coffeeNorm.valid) {
    recommendedVenue = stonfiNorm.valid ? 'stonfi' : 'swap.coffee';
    const degradeStatus = policy.strictDualVenue ? 'BLOCK' : 'CAUTION';
    addCheck(
      'VENUE_AVAILABILITY',
      degradeStatus,
      1,
      '2 venues',
      `Only ${recommendedVenue} returned a quote; cross-aggregator spread cannot be independently verified`,
    );
  } else {
    addCheck(
      'VENUE_AVAILABILITY',
      'BLOCK',
      0,
      '2 venues',
      'Neither STON.fi nor swap.coffee returned a valid executable quote (fail-closed)',
    );
  }

  // 4. Price Impact % Check
  if (stonfiNorm.valid || coffeeNorm.valid) {
    const activeQuote = recommendedVenue === 'stonfi' ? stonfiNorm : coffeeNorm;
    const worstImpactPct = round(
      Math.max(
        stonfiNorm.valid ? stonfiNorm.priceImpactPct : 0,
        coffeeNorm.valid ? coffeeNorm.priceImpactPct : 0,
      ),
      4,
    );
    const selectedImpactPct = activeQuote.priceImpactPct;

    if (activeQuote.priceImpactKnown === false) {
      addCheck(
        'PRICE_IMPACT',
        'CAUTION',
        null,
        `<= ${policy.cautionPriceImpactPct}% (verified USD ref)`,
        `Selected route (${recommendedVenue}) price impact is unverified (unpriced asset USD reference)`,
      );
    } else if (selectedImpactPct > policy.blockPriceImpactPct) {
      addCheck(
        'PRICE_IMPACT',
        'BLOCK',
        selectedImpactPct,
        `<= ${policy.blockPriceImpactPct}%`,
        `Selected route (${recommendedVenue}) price impact (${selectedImpactPct}%) exceeds hard block ceiling (${policy.blockPriceImpactPct}%)`,
      );
    } else if (selectedImpactPct > policy.cautionPriceImpactPct || worstImpactPct > policy.blockPriceImpactPct) {
      addCheck(
        'PRICE_IMPACT',
        'CAUTION',
        selectedImpactPct,
        `<= ${policy.cautionPriceImpactPct}%`,
        `Elevated route price impact (selected: ${selectedImpactPct}%, max across venues: ${worstImpactPct}%)`,
      );
    } else {
      addCheck(
        'PRICE_IMPACT',
        'ALLOW',
        selectedImpactPct,
        `<= ${policy.cautionPriceImpactPct}%`,
        `Selected route (${recommendedVenue}) price impact (${selectedImpactPct}%) within policy`,
      );
    }
  }

  // 4b. Omniston RFQ Quote Freshness & Fee Burden Checks (active whenever quote carries RFQ deadline/timestamp or elevated fee)
  if (stonfiNorm.valid) {
    if (stonfiNorm.tradeStartDeadline !== null && nowSec >= stonfiNorm.tradeStartDeadline) {
      addCheck(
        'QUOTE_FRESHNESS',
        'BLOCK',
        nowSec - stonfiNorm.tradeStartDeadline,
        'nowSec < tradeStartDeadline',
        `STON.fi Omniston RFQ tradeStartDeadline (${stonfiNorm.tradeStartDeadline}) has expired at ${nowSec}`,
      );
    } else if (stonfiNorm.quoteTimestamp !== null) {
      const ageSec = Math.max(0, nowSec - stonfiNorm.quoteTimestamp);
      if (ageSec > policy.blockQuoteAgeSec) {
        addCheck(
          'QUOTE_FRESHNESS',
          'BLOCK',
          ageSec,
          `<= ${policy.blockQuoteAgeSec}s`,
          `STON.fi Omniston quote age (${ageSec}s) exceeds hard staleness cap (${policy.blockQuoteAgeSec}s)`,
        );
      } else if (ageSec > policy.maxQuoteAgeSec) {
        addCheck(
          'QUOTE_FRESHNESS',
          'CAUTION',
          ageSec,
          `<= ${policy.maxQuoteAgeSec}s`,
          `STON.fi Omniston quote age (${ageSec}s) exceeds recommended freshness (${policy.maxQuoteAgeSec}s)`,
        );
      }
    }

    if (stonfiNorm.feePct > policy.blockFeePct) {
      addCheck(
        'FEE_BURDEN',
        'BLOCK',
        stonfiNorm.feePct,
        `<= ${policy.blockFeePct}%`,
        `STON.fi / Omniston fee burden (${stonfiNorm.feePct}%) exceeds hard block ceiling (${policy.blockFeePct}%)`,
      );
    } else if (stonfiNorm.feePct > policy.cautionFeePct) {
      addCheck(
        'FEE_BURDEN',
        'CAUTION',
        stonfiNorm.feePct,
        `<= ${policy.cautionFeePct}%`,
        `STON.fi / Omniston fee burden (${stonfiNorm.feePct}%) exceeds standard cap (${policy.cautionFeePct}%)`,
      );
    }
  }

  // 5. Route Hops, Splits, Intermediate Hop Safety & Partial Fill Check
  if (coffeeNorm.valid) {
    if (coffeeNorm.blacklistedIntermediates && coffeeNorm.blacklistedIntermediates.length > 0) {
      addCheck(
        'ROUTE_COMPLEXITY',
        'BLOCK',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount, blacklistedIntermediates: coffeeNorm.blacklistedIntermediates },
        '0 blacklisted intermediate tokens',
        `swap.coffee route traverses blacklisted intermediate hop token(s): ${coffeeNorm.blacklistedIntermediates.join(', ')}`,
      );
    } else if (!coffeeNorm.allFulfilled) {
      addCheck(
        'ROUTE_COMPLEXITY',
        'BLOCK',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount, allFulfilled: false },
        'all legs fully_fulfilled',
        'swap.coffee route contains partially fulfilled or unfillable pool leg(s)',
      );
    } else if (coffeeNorm.maxHops > policy.blockMaxHops || coffeeNorm.splitCount > policy.blockMaxSplits) {
      addCheck(
        'ROUTE_COMPLEXITY',
        'BLOCK',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount },
        `hops <= ${policy.blockMaxHops}, splits <= ${policy.blockMaxSplits}`,
        `swap.coffee route complexity (${coffeeNorm.maxHops} hops, ${coffeeNorm.splitCount} splits) exceeds async TON execution safety cap`,
      );
    } else if (coffeeNorm.unverifiedIntermediates && coffeeNorm.unverifiedIntermediates.length > 0) {
      addCheck(
        'ROUTE_COMPLEXITY',
        'CAUTION',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount, unverifiedIntermediates: coffeeNorm.unverifiedIntermediates },
        'whitelisted intermediate hop tokens',
        `swap.coffee route traverses unverified intermediate hop token(s): ${coffeeNorm.unverifiedIntermediates.join(', ')}`,
      );
    } else if (coffeeNorm.maxHops > policy.cautionMaxHops || coffeeNorm.splitCount > policy.cautionMaxSplits) {
      addCheck(
        'ROUTE_COMPLEXITY',
        'CAUTION',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount },
        `hops <= ${policy.cautionMaxHops}, splits <= ${policy.cautionMaxSplits}`,
        `Multi-hop/split route (${coffeeNorm.maxHops} hops, ${coffeeNorm.splitCount} splits, rec. gas ${coffeeNorm.recommendedGasTon} TON)`,
      );
    } else {
      addCheck(
        'ROUTE_COMPLEXITY',
        'ALLOW',
        { maxHops: coffeeNorm.maxHops, splits: coffeeNorm.splitCount },
        `hops <= ${policy.cautionMaxHops}, splits <= ${policy.cautionMaxSplits}`,
        `Clean swap.coffee routing (${coffeeNorm.maxHops} hop(s), ${coffeeNorm.splitCount} split(s) across ${coffeeNorm.dexes.join(', ') || 'TON DEX'})`,
      );
    }
  } else if (stonfiNorm.valid) {
    const hops = stonfiNorm.routeHops;
    const st = hops > policy.blockMaxHops ? 'BLOCK' : hops > policy.cautionMaxHops ? 'CAUTION' : 'ALLOW';
    addCheck(
      'ROUTE_COMPLEXITY',
      st,
      { maxHops: hops, splits: 1 },
      `hops <= ${policy.cautionMaxHops}`,
      `STON.fi route (${hops} hop(s))`,
    );
  }

  // 6. Input & Output Jetton Trust + Mint/Admin/Honeypot Redlines
  const inMeta = isNativeTonAddress(rawInToken)
    ? { address: SWAP_COFFEE_NATIVE_RAW, symbol: 'TON', verification: 'WHITELISTED', mintable: false }
    : (input?.inputJettonMeta || null);
  const outMeta = isNativeTonAddress(rawOutToken)
    ? { address: SWAP_COFFEE_NATIVE_RAW, symbol: 'TON', verification: 'WHITELISTED', mintable: false }
    : (input?.outputJettonMeta || null);

  const inputAudit = auditTokensDbJetton(inMeta, input?.snapshotInputAsset || null, policy);
  const outputAudit = auditTokensDbJetton(outMeta, input?.snapshotOutputAsset || null, policy);

  addCheck(
    'INPUT_JETTON_TRUST',
    inputAudit.verdict,
    { symbol: inputAudit.symbol, verification: inputAudit.verification, trustScore: inputAudit.trustScore },
    `WHITELISTED & trust >= ${policy.cautionTrustScoreMin}`,
    inputAudit.redlines[0] ||
      `Input ${inputAudit.symbol}: ${inputAudit.verification}, trust=${inputAudit.trustScore ?? 'n/a'} (${inputAudit.flags.join(', ') || 'CLEAN'})`,
  );

  addCheck(
    'OUTPUT_JETTON_TRUST',
    outputAudit.verdict,
    { symbol: outputAudit.symbol, verification: outputAudit.verification, trustScore: outputAudit.trustScore },
    `WHITELISTED & trust >= ${policy.cautionTrustScoreMin}`,
    outputAudit.redlines[0] ||
      `Output ${outputAudit.symbol}: ${outputAudit.verification}, trust=${outputAudit.trustScore ?? 'n/a'} (${outputAudit.flags.join(', ') || 'CLEAN'})`,
  );

  const hasBlock = checks.some((c) => c.status === 'BLOCK');
  const hasCaution = checks.some((c) => c.status === 'CAUTION');
  const verdict = hasBlock ? 'BLOCK' : hasCaution ? 'CAUTION' : 'ALLOW';

  const metrics = {
    inputAmount,
    slippageBps,
    stonfiOutputAmount: stonfiNorm.valid ? stonfiNorm.outputAmount : null,
    swapCoffeeOutputAmount: coffeeNorm.valid ? coffeeNorm.outputAmount : null,
    spreadDeltaPct,
    spreadDeltaBps,
    outputAdvantagePct,
    stonfiPriceImpactPct: stonfiNorm.valid ? stonfiNorm.priceImpactPct : null,
    swapCoffeePriceImpactPct: coffeeNorm.valid ? coffeeNorm.priceImpactPct : null,
    swapCoffeeMaxHops: coffeeNorm.valid ? coffeeNorm.maxHops : null,
    swapCoffeeSplits: coffeeNorm.valid ? coffeeNorm.splitCount : null,
    swapCoffeeDexes: coffeeNorm.valid ? coffeeNorm.dexes : [],
    swapCoffeeRecommendedGasTon: coffeeNorm.valid ? coffeeNorm.recommendedGasTon : null,
    stonfiRecommendedGasTon: stonfiNorm.valid ? stonfiNorm.recommendedGasTon : null,
  };

  const receiptBody = {
    schema: 'ton-omniston-ai-guard/cross-aggregator-receipt/v1.1',
    inputToken: rawInToken || null,
    outputToken: rawOutToken || null,
    verdict,
    allowSignature: verdict === 'ALLOW',
    recommendedVenue: verdict === 'BLOCK' ? null : recommendedVenue,
    metrics,
    checks,
    evaluatedAtSec: nowSec,
  };

  return {
    verdict,
    allowSignature: verdict === 'ALLOW',
    requiresHumanConfirmation: verdict === 'CAUTION',
    recommendedVenue: verdict === 'BLOCK' ? null : recommendedVenue,
    reasons,
    metrics,
    venues: {
      stonfi: stonfiNorm.valid ? stonfiNorm : null,
      swapCoffee: coffeeNorm.valid ? coffeeNorm : null,
    },
    tokenAudits: {
      input: inputAudit,
      output: outputAudit,
    },
    upstreamStatus: input?.upstreamStatus || null,
    checks,
    receipt: {
      ...receiptBody,
      receiptHash: computeReceiptHash(receiptBody),
    },
  };
}

async function readBoundedJson(res, maxBytes = INPUT_BOUNDS.MAX_HTTP_RESPONSE_BYTES) {
  const reader = res.body?.getReader?.();
  if (!reader) {
    const txt = await res.text();
    if (Buffer.byteLength(txt, 'utf8') > maxBytes) {
      throw new Error(`HTTP response exceeded ${maxBytes} bytes cap`);
    }
    return JSON.parse(txt);
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`HTTP response exceeded ${maxBytes} bytes cap`);
    }
    chunks.push(value);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return JSON.parse(text);
}

/**
 * Create a zero-dependency, mockable adapter for live swap.coffee (Route v1 + TokensDB v3) & STON.fi Simulate APIs.
 */
export function createSwapCoffeeAdapter(options = {}) {
  const fetchFn = options.fetchImpl || globalThis.fetch;
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 12000;
  const retryDelayMs = Number.isFinite(options.retryDelayMs) && options.retryDelayMs >= 0 ? options.retryDelayMs : 1150;
  const apiKey = typeof options.apiKey === 'string' && options.apiKey.trim() ? options.apiKey.trim() : null;
  const minIntervalMs = Number.isFinite(options.minIntervalMs) && options.minIntervalMs >= 0
    ? options.minIntervalMs
    : (options.fetchImpl || apiKey ? 0 : 1050);
  const userAgent = 'ton-omniston-ai-guard/1.1.1 (+https://github.com/xgbtxy/ton-omniston-ai-guard)';

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let swapCoffeeGate = Promise.resolve();
  let lastSwapCoffeeReqAt = 0;

  async function paceSwapCoffeeHost(url) {
    if (minIntervalMs <= 0 || !String(url).includes('swap.coffee')) return;
    const prev = swapCoffeeGate;
    let release;
    swapCoffeeGate = new Promise((r) => { release = r; });
    await prev;
    try {
      const elapsed = Date.now() - lastSwapCoffeeReqAt;
      if (lastSwapCoffeeReqAt > 0 && elapsed < minIntervalMs) {
        await sleep(minIntervalMs - elapsed);
      }
      lastSwapCoffeeReqAt = Date.now();
    } finally {
      release();
    }
  }

  async function requestJson(url, init = {}, maxAttempts = 3) {
    if (typeof fetchFn !== 'function') {
      return { ok: false, status: 0, error: 'fetch implementation unavailable' };
    }
    const headers = {
      Accept: 'application/json',
      'User-Agent': userAgent,
      ...(apiKey ? { 'X-Api-Key': apiKey } : {}),
      ...(init.headers || {}),
    };

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      await paceSwapCoffeeHost(url);
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetchFn(url, { ...init, headers, signal: ctrl.signal });
        if (res.status === 429 && attempt + 1 < maxAttempts) {
          clearTimeout(timer);
          if (retryDelayMs > 0) {
            const backoffMs = retryDelayMs * (2 ** attempt);
            await sleep(backoffMs);
          }
          continue;
        }
        if (!res.ok) {
          return { ok: false, status: res.status, error: `HTTP ${res.status}` };
        }
        const data = await readBoundedJson(res);
        return { ok: true, status: res.status, data };
      } catch (err) {
        return { ok: false, status: 0, error: err?.message || 'network error' };
      } finally {
        clearTimeout(timer);
      }
    }
    return { ok: false, status: 429, error: 'HTTP 429 rate limit exceeded' };
  }

  return {
    async fetchSwapCoffeeRoute({ inputAddress, outputAddress, inputAmount, maxLength = 4, maxSplits = 4 }) {
      const inToken = isNativeTonAddress(inputAddress)
        ? { blockchain: 'ton', address: 'native' }
        : { blockchain: 'ton', address: inputAddress };
      const outToken = isNativeTonAddress(outputAddress)
        ? { blockchain: 'ton', address: 'native' }
        : { blockchain: 'ton', address: outputAddress };

      return requestJson(SWAP_COFFEE_ROUTE_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          input_token: inToken,
          output_token: outToken,
          input_amount: inputAmount,
          max_length: maxLength,
          max_splits: maxSplits,
        }),
      }, 3);
    },

    async fetchTokensDbJetton(address) {
      const target = isNativeTonAddress(address) ? SWAP_COFFEE_NATIVE_RAW : address;
      return requestJson(`${SWAP_COFFEE_TOKENS_URL}/${encodeURIComponent(target)}`, { method: 'GET' }, 3);
    },

    async fetchStonfiSimulate({ offerAddress, askAddress, offerUnits, slippageTolerance = '0.01' }) {
      const offer = isNativeTonAddress(offerAddress) ? NATIVE_TON_ADDRESS : offerAddress;
      const ask = isNativeTonAddress(askAddress) ? NATIVE_TON_ADDRESS : askAddress;
      const qs = new URLSearchParams({
        offer_address: offer,
        ask_address: ask,
        units: String(offerUnits),
        slippage_tolerance: String(slippageTolerance),
      });
      return requestJson(`${STONFI_SIMULATE_URL}?${qs.toString()}`, { method: 'POST' }, 2);
    },
  };
}

function buildDeterministicSnapshotStonfiQuote(snapshot, inAsset, outAsset, inputAmount) {
  if (!snapshot || !inAsset || !outAsset) return null;
  const pools = findPoolsForPair(snapshot, inAsset.contract_address, outAsset.contract_address);
  const bestPool = pools[0];
  if (!bestPool) return null;
  const inPrice = Number(inAsset.dex_price_usd || inAsset.third_party_price_usd || 0);
  const outPrice = Number(outAsset.dex_price_usd || outAsset.third_party_price_usd || 0);
  if (!(inPrice > 0 && outPrice > 0)) return null;
  const tradeUsd = inputAmount * inPrice;
  const depth = analyzePoolDepth(bestPool, tradeUsd);
  if (depth.verdict === 'BLOCK' && depth.tvlUsd <= 0) return null;
  const totalDragPct = (depth.estimatedImpactBps + depth.feeBps) / 100;
  const expectedOut = ((tradeUsd * Math.max(0, 1 - totalDragPct / 100)) / outPrice);
  if (!(expectedOut > 0)) return null;
  return {
    resolverName: 'STON.fi Snapshot Pool Model',
    pool_address: bestPool.address,
    inputAmount,
    outputAmount: expectedOut,
    priceImpactPct: round(depth.estimatedImpactBps / 100, 4),
    fee_percent: round(depth.feeBps / 10000, 6),
    routeHops: 1,
    recommendedGasTon: 0.25,
  };
}

/**
 * End-to-end async cross-aggregator comparison orchestrator (used by MCP `compare_ton_aggregators` + CLI).
 */
export async function compareTonAggregators(params, options = {}) {
  assertValidSwapRequest(params);

  const snapshot = options.snapshot || null;
  const live = params.live !== undefined ? Boolean(params.live) : (options.live !== false);
  const adapter = options.adapter || createSwapCoffeeAdapter(options.adapterOptions || {});

  const snapIn = snapshot ? findAssetInSnapshot(snapshot, params.inputToken) : null;
  const snapOut = snapshot ? findAssetInSnapshot(snapshot, params.outputToken) : null;

  const inputAddress = snapIn?.contract_address || (isNativeTonAddress(params.inputToken) ? NATIVE_TON_ADDRESS : params.inputToken.trim());
  const outputAddress = snapOut?.contract_address || (isNativeTonAddress(params.outputToken) ? NATIVE_TON_ADDRESS : params.outputToken.trim());

  let inputDecimals = Number.isInteger(params.inputDecimals)
    ? params.inputDecimals
    : (Number.isInteger(snapIn?.decimals) ? snapIn.decimals : 9);
  let outputDecimals = Number.isInteger(params.outputDecimals)
    ? params.outputDecimals
    : (Number.isInteger(snapOut?.decimals) ? snapOut.decimals : 9);
  let inputDecimalsVerified = (
    Number.isInteger(params.inputDecimals) ||
    Number.isInteger(snapIn?.decimals) ||
    isNativeTonAddress(inputAddress)
  );

  const amt = parseStrictFinite(params.inputAmount, 'inputAmount').value;
  const slippageBps = params.slippageBps !== undefined
    ? parseStrictFinite(params.slippageBps, 'slippageBps').value
    : 100;

  let stonfiQuote = params.stonfiQuote ?? null;
  let swapCoffeeRoute = params.swapCoffeeRoute ?? null;
  let inputJettonMeta = params.inputJettonMeta ?? null;
  let outputJettonMeta = params.outputJettonMeta ?? null;

  if (Number.isInteger(inputJettonMeta?.decimals)) {
    inputDecimals = inputJettonMeta.decimals;
    inputDecimalsVerified = true;
  }
  if (Number.isInteger(outputJettonMeta?.decimals)) {
    outputDecimals = outputJettonMeta.decimals;
  }

  const upstreamStatus = {
    stonfi: stonfiQuote ? 'provided' : (live ? 'pending' : 'skipped-offline'),
    swapCoffeeRoute: swapCoffeeRoute ? 'provided' : (live ? 'pending' : 'skipped-offline'),
    inputTokensDb: inputJettonMeta ? 'provided' : (isNativeTonAddress(inputAddress) ? 'native' : (live ? 'pending' : 'skipped-offline')),
    outputTokensDb: outputJettonMeta ? 'provided' : (isNativeTonAddress(outputAddress) ? 'native' : (live ? 'pending' : 'skipped-offline')),
  };

  if (live) {
    // 1. Fetch TokensDB metadata first if needed (resolves exact decimals before any venue simulation + paced >=1 req/s)
    if (!inputJettonMeta && !isNativeTonAddress(inputAddress)) {
      const r = await adapter.fetchTokensDbJetton(inputAddress);
      if (r.ok && r.data) {
        inputJettonMeta = r.data;
        if (Number.isInteger(r.data.decimals)) {
          inputDecimals = r.data.decimals;
          inputDecimalsVerified = true;
        }
        upstreamStatus.inputTokensDb = 'live-ok';
      } else {
        upstreamStatus.inputTokensDb = `error:${r.error || r.status}`;
      }
    }
    if (!outputJettonMeta && !isNativeTonAddress(outputAddress)) {
      const r = await adapter.fetchTokensDbJetton(outputAddress);
      if (r.ok && r.data) {
        outputJettonMeta = r.data;
        if (Number.isInteger(r.data.decimals)) outputDecimals = r.data.decimals;
        upstreamStatus.outputTokensDb = 'live-ok';
      } else {
        upstreamStatus.outputTokensDb = `error:${r.error || r.status}`;
      }
    }

    const runSwapCoffeeTask = async () => {
      const r = await adapter.fetchSwapCoffeeRoute({
        inputAddress,
        outputAddress,
        inputAmount: amt,
      });
      if (r.ok && r.data) {
        swapCoffeeRoute = r.data;
        if (!inputDecimalsVerified && Number.isInteger(r.data?.input_token?.metadata?.decimals)) {
          inputDecimals = r.data.input_token.metadata.decimals;
          inputDecimalsVerified = true;
        }
        if (Number.isInteger(r.data?.output_token?.metadata?.decimals)) {
          outputDecimals = r.data.output_token.metadata.decimals;
        }
        upstreamStatus.swapCoffeeRoute = 'live-ok';
      } else {
        upstreamStatus.swapCoffeeRoute = `error:${r.error || r.status}`;
      }
    };

    const runStonfiTask = async (frozenInDecimals) => {
      const atomicIn = humanToAtomicUnits(amt, frozenInDecimals);
      const slipTol = (slippageBps / 10000).toFixed(4);
      const r = await adapter.fetchStonfiSimulate({
        offerAddress: inputAddress,
        askAddress: outputAddress,
        offerUnits: atomicIn,
        slippageTolerance: slipTol,
      });
      if (r.ok && r.data && r.data.ask_units && Number(r.data.ask_units) > 0) {
        stonfiQuote = r.data;
        upstreamStatus.stonfi = 'live-ok';
      } else {
        const fallback = buildDeterministicSnapshotStonfiQuote(snapshot, snapIn, snapOut, amt);
        if (fallback) {
          stonfiQuote = fallback;
          upstreamStatus.stonfi = `snapshot-fallback(${r.error || 'no-direct-route'})`;
        } else {
          upstreamStatus.stonfi = `error:${r.error || r.status || 'empty-ask-units'}`;
        }
      }
    };

    // 2. If inputDecimals is still unverified (off-snapshot & TokensDB unavailable), resolve swap.coffee route first so STON.fi never simulates with wrong decimals
    if (!inputDecimalsVerified && !swapCoffeeRoute && !stonfiQuote) {
      await runSwapCoffeeTask();
      if (inputDecimalsVerified) {
        await runStonfiTask(inputDecimals);
      } else {
        upstreamStatus.stonfi = 'skipped-unverified-input-decimals';
      }
    } else {
      const frozenInDecimals = inputDecimals;
      const tasks = [];
      if (!swapCoffeeRoute) tasks.push(runSwapCoffeeTask());
      if (!stonfiQuote) tasks.push(runStonfiTask(frozenInDecimals));
      await Promise.all(tasks);
    }
  } else if (!stonfiQuote && snapshot) {
    const fallback = buildDeterministicSnapshotStonfiQuote(snapshot, snapIn, snapOut, amt);
    if (fallback) {
      stonfiQuote = fallback;
      upstreamStatus.stonfi = 'snapshot-offline';
    }
  }

  return evaluateAggregatorComparison(
    {
      inputToken: inputAddress,
      outputToken: outputAddress,
      inputAmount: amt,
      slippageBps,
      inputDecimals,
      outputDecimals,
      stonfiQuote,
      swapCoffeeRoute,
      inputJettonMeta,
      outputJettonMeta,
      snapshotInputAsset: snapIn,
      snapshotOutputAsset: snapOut,
      nowSec: params.nowSec,
      upstreamStatus,
    },
    params.policy || {},
  );
}
