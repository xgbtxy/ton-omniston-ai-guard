#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_POLICY,
  NATIVE_TON_ADDRESS,
  analyzePoolDepth,
  auditJetton,
  checkSwapRedlines,
  evaluateOmnistonQuote,
  findAssetInSnapshot,
  findPoolsForPair,
} from '../src/guard.mjs';
import {
  DEFAULT_CROSS_POLICY,
  compareTonAggregators,
} from '../src/swapCoffeeGuard.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SNAPSHOT_PATH = resolve(__dirname, '..', 'docs', 'data', 'snapshot.json');

export const MAX_FRAME_BYTES = 2 * 1024 * 1024; // 2MB hard OOM cap
const SERVER_INFO = {
  name: 'ton-omniston-ai-guard',
  version: '1.1.0',
};
const PROTOCOL_VERSION = '2024-11-05';

let cachedSnapshot = null;

function loadSnapshot() {
  if (cachedSnapshot) return cachedSnapshot;
  try {
    const raw = readFileSync(SNAPSHOT_PATH, 'utf8');
    cachedSnapshot = JSON.parse(raw);
    return cachedSnapshot;
  } catch {
    return { generatedAt: null, dexStats: {}, summary: {}, jettons: [], pools: [] };
  }
}

function isValidTonAddress(addr) {
  const s = String(addr || '').trim();
  return /^[A-Za-z0-9_-]{48}$/.test(s) || /^-?\d+:[0-9a-fA-F]{64}$/.test(s);
}

async function fetchTonApiJetton(address, timeoutMs = 5000) {
  const clean = String(address || '').trim();
  if (!isValidTonAddress(clean)) return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`https://tonapi.io/v2/jettons/${encodeURIComponent(clean)}`, {
      headers: { 'User-Agent': 'ton-omniston-ai-guard/1.1.0', Accept: 'application/json' },
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    return {
      contract_address: clean,
      symbol: data.metadata?.symbol || 'UNKNOWN',
      display_name: data.metadata?.name || 'Unknown Jetton',
      decimals: Number.isFinite(Number(data.metadata?.decimals)) ? Number(data.metadata.decimals) : 9,
      mintable: typeof data.mintable === 'boolean' ? data.mintable : null,
      admin_address: data.admin?.address || null,
      admin_is_scam: Boolean(data.admin?.is_scam),
      verification: data.verification || 'none',
      holders_count: data.holders_count !== undefined && data.holders_count !== null && Number.isFinite(Number(data.holders_count))
        ? Number(data.holders_count)
        : null,
      audit_source: 'tonapi-live',
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export const TOOLS = [
  {
    name: 'ton_jetton_risk_audit',
    description: 'Audit a TON Jetton by symbol or contract address for mintable/admin authority, blacklist/deprecation flags, holder concentration, and oracle price divergence.',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'TON Jetton symbol (e.g. USDT, NOT, STON, tsTON) or EQ... contract address' },
        liveLookup: { type: 'boolean', description: 'If true and token is not in local snapshot, query live TonAPI v2', default: false },
      },
      required: ['token'],
    },
  },
  {
    name: 'stonfi_pool_depth_scan',
    description: 'Scan STON.fi liquidity pools by token symbol/address or rank top pools by TVL/24h volume with constant-product price impact bps for a given trade USD size.',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'Optional token symbol or contract address to filter pools' },
        tradeUsd: { type: 'number', description: 'Trade size in USD to simulate price impact bps (default: 10000)', default: 10000 },
        limit: { type: 'number', description: 'Max pools to return (1-50, default: 10)', default: 10 },
        sortBy: { type: 'string', enum: ['tvl', 'volume', 'impact'], default: 'tvl' },
      },
    },
  },
  {
    name: 'omniston_quote_guard',
    description: 'Evaluate an @ston-fi/omniston-sdk v1beta8/legacy RFQ Quote object against fail-closed pre-signature guardrails (price impact, route spread, pool depth, Jetton redlines, integrator/protocol fees, slippage cap, expiry) and return deterministic SAFE/WARN/BLOCK + SHA-256 receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        quote: {
          type: 'object',
          description: 'Omniston SDK Quote object (quoteId, resolverName, bidAssetAddress, askAssetAddress, bidUnits, askUnits, protocolFeeUnits, integratorFeeUnits, integratorFeePips, quoteTimestamp, tradeStartDeadline, slippageBps, etc.)',
        },
        policy: {
          type: 'object',
          description: 'Optional risk policy threshold overrides (maxSlippageBps, hardBlockSlippageBps, warnPriceImpactBps, blockPriceImpactBps, minPoolTvlUsd, etc.)',
        },
        liveLookup: {
          type: 'boolean',
          description: 'If true (default), auto-query live TonAPI v2 when bidAsset or askAsset is outside local snapshot; fails closed (BLOCK) if unverified',
          default: true,
        },
      },
      required: ['quote'],
    },
  },
  {
    name: 'ton_swap_redline_check',
    description: 'Run an end-to-end pre-swap redline check for a TON/Jetton swap pair (offerToken -> askToken) with USD trade size and slippage tolerance against live STON.fi pool depth and Jetton audits.',
    inputSchema: {
      type: 'object',
      properties: {
        offerToken: { type: 'string', description: 'Offer token symbol or address (e.g. TON, USDT)' },
        askToken: { type: 'string', description: 'Ask token symbol or address (e.g. USDT, STON, NOT)' },
        amountUsd: { type: 'number', description: 'Trade notional in USD (default: 1000)', default: 1000 },
        slippageBps: { type: 'number', description: 'Slippage tolerance in bps (default: 100)', default: 100 },
        routeSpreadBps: { type: 'number', description: 'Optional quoted route spread in bps to test' },
        policy: { type: 'object', description: 'Optional risk policy overrides' },
      },
      required: ['offerToken', 'askToken'],
    },
  },
  {
    name: 'compare_ton_aggregators',
    description: 'Cross-compare a TON/Jetton swap across STON.fi Omniston RFQ and swap.coffee Aggregator + TokensDB v3 (spread delta %, route hops/splits, price impact %, Jetton verification/trust score, mint/admin/honeypot redlines, max-slippage ceiling) and return deterministic ALLOW/CAUTION/BLOCK + canonical SHA-256 audit receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        inputToken: { type: 'string', description: 'Source asset symbol or EQ.../0:... contract address (e.g. TON, USDT)' },
        outputToken: { type: 'string', description: 'Destination asset symbol or EQ.../0:... contract address (e.g. USDT, STON, NOT)' },
        inputAmount: { type: 'number', description: 'Human-readable input token amount > 0 (e.g. 100 for 100 TON)' },
        slippageBps: { type: 'number', description: 'Max allowed slippage tolerance in bps (default: 100)', default: 100 },
        live: { type: 'boolean', description: 'Fetch live quotes & TokensDB v3 metadata from STON.fi and swap.coffee (default: true)', default: true },
        stonfiQuote: { type: 'object', description: 'Optional pre-fetched Omniston Quote or STON.fi simulate payload for deterministic replay' },
        swapCoffeeRoute: { type: 'object', description: 'Optional pre-fetched swap.coffee /v1/route payload for deterministic replay' },
        inputJettonMeta: { type: 'object', description: 'Optional pre-fetched swap.coffee TokensDB v3 metadata for inputToken' },
        outputJettonMeta: { type: 'object', description: 'Optional pre-fetched swap.coffee TokensDB v3 metadata for outputToken' },
        policy: { type: 'object', description: 'Optional cross-aggregator policy threshold overrides' },
      },
      required: ['inputToken', 'outputToken', 'inputAmount'],
    },
  },
];

async function handleToolCall(name, args = {}, runtimeOptions = {}) {
  const snapshot = loadSnapshot();

  if (name === 'ton_jetton_risk_audit') {
    const token = String(args.token || '').trim();
    if (!token) throw new Error('Parameter "token" is required');
    let asset = findAssetInSnapshot(snapshot, token);

    if (!asset && args.liveLookup) {
      asset = await fetchTonApiJetton(token);
    }

    const audit = auditJetton(asset);
    return {
      snapshotGeneratedAt: snapshot.generatedAt,
      foundInSnapshot: Boolean(asset && asset.audit_source !== 'tonapi-live'),
      audit,
      rawAsset: asset ? {
        contract_address: asset.contract_address,
        symbol: asset.symbol,
        display_name: asset.display_name,
        dex_price_usd: asset.dex_price_usd ?? null,
        third_party_price_usd: asset.third_party_price_usd ?? null,
        aggregate_pool_tvl_usd: asset.aggregate_pool_tvl_usd ?? null,
        audit_source: asset.audit_source ?? null,
      } : null,
    };
  }

  if (name === 'stonfi_pool_depth_scan') {
    const tradeUsd = Number.isFinite(Number(args.tradeUsd)) ? Number(args.tradeUsd) : 10000;
    const limit = Math.max(1, Math.min(50, Number(args.limit) || 10));
    const sortBy = args.sortBy || 'tvl';
    const tokenQuery = args.token ? String(args.token).trim().toLowerCase() : '';

    let matchedAddr = null;
    if (tokenQuery) {
      const asset = findAssetInSnapshot(snapshot, tokenQuery);
      if (asset) matchedAddr = asset.contract_address.toLowerCase();
    }

    const list = (snapshot.pools || []).filter((p) => {
      if (!tokenQuery) return true;
      if (matchedAddr) {
        return p.token0_address.toLowerCase() === matchedAddr || p.token1_address.toLowerCase() === matchedAddr;
      }
      return (
        p.pair.toLowerCase().includes(tokenQuery) ||
        p.token0_symbol.toLowerCase() === tokenQuery ||
        p.token1_symbol.toLowerCase() === tokenQuery ||
        p.address.toLowerCase() === tokenQuery
      );
    });

    const analyzed = list.map((p) => ({
      address: p.address,
      pair: p.pair,
      tvlUsd: p.tvl_usd,
      volume24hUsd: p.volume_24h_usd,
      apy7dPct: p.apy_7d,
      ...analyzePoolDepth(p, tradeUsd),
    }));

    if (sortBy === 'volume') analyzed.sort((a, b) => b.volume24hUsd - a.volume24hUsd);
    else if (sortBy === 'impact') analyzed.sort((a, b) => a.estimatedImpactBps - b.estimatedImpactBps);
    else analyzed.sort((a, b) => b.tvlUsd - a.tvlUsd);

    return {
      snapshotGeneratedAt: snapshot.generatedAt,
      tradeUsd,
      totalMatched: analyzed.length,
      pools: analyzed.slice(0, limit),
    };
  }

  if (name === 'omniston_quote_guard') {
    if (!args.quote || typeof args.quote !== 'object') {
      throw new Error('Parameter "quote" must be an Omniston Quote object');
    }
    const q = args.quote;
    const bidAddr = typeof q.bidAssetAddress === 'object' ? q.bidAssetAddress?.address : (q.bidAssetAddress || q.offerAddress);
    const askAddr = typeof q.askAssetAddress === 'object' ? q.askAssetAddress?.address : (q.askAssetAddress || q.askAddress);

    const allowLiveLookup = args.liveLookup !== false;
    let bidAsset = findAssetInSnapshot(snapshot, bidAddr);
    let askAsset = findAssetInSnapshot(snapshot, askAddr);

    if (!bidAsset && allowLiveLookup && bidAddr && bidAddr !== NATIVE_TON_ADDRESS) {
      bidAsset = await fetchTonApiJetton(bidAddr);
    }
    if (!askAsset && allowLiveLookup && askAddr && askAddr !== NATIVE_TON_ADDRESS) {
      askAsset = await fetchTonApiJetton(askAddr);
    }

    const pools = bidAsset && askAsset
      ? findPoolsForPair(snapshot, bidAsset.contract_address, askAsset.contract_address)
      : [];

    return {
      snapshotGeneratedAt: snapshot.generatedAt,
      policyDefaults: DEFAULT_POLICY,
      result: evaluateOmnistonQuote(
        q,
        { bidAsset, askAsset, pool: pools[0] || null },
        args.policy || {},
      ),
    };
  }

  if (name === 'ton_swap_redline_check') {
    if (!args.offerToken || !args.askToken) {
      throw new Error('Parameters "offerToken" and "askToken" are required');
    }
    return {
      snapshotGeneratedAt: snapshot.generatedAt,
      result: checkSwapRedlines(args, snapshot, args.policy || {}),
    };
  }

  if (name === 'compare_ton_aggregators') {
    const result = await compareTonAggregators(args, {
      snapshot,
      adapter: runtimeOptions.adapter,
    });
    return {
      snapshotGeneratedAt: snapshot.generatedAt,
      policyDefaults: DEFAULT_CROSS_POLICY,
      result,
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

export async function handleJsonRpcMessage(msg, runtimeOptions = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (method === 'notifications/initialized' || (id === undefined && method?.startsWith('notifications/'))) {
    return null;
  }

  try {
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      const data = await handleToolCall(toolName, toolArgs, runtimeOptions);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    if (method === 'tools/call') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
          isError: true,
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32603, message: err.message },
    };
  }
}

function parseCliFlags(args) {
  const flags = { _: [] };
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-v' || token === '-h') {
      flags[token.slice(1)] = true;
    } else {
      flags._.push(token);
    }
  }
  return flags;
}

const CLI_HELP = `TON Omniston AI Guard v${SERVER_INFO.version} — MCP Server & CLI

Usage:
  ton-omniston-ai-guard                          Start stdio JSON-RPC 2.0 MCP server (default)
  ton-omniston-ai-guard compare --from <token> --to <token> --amount <n> [--slippage-bps <bps>] [--offline]
  ton-omniston-ai-guard audit --token <token> [--live]
  ton-omniston-ai-guard pools [--token <token>] [--usd <n>] [--limit <n>]
  ton-omniston-ai-guard redline --from <token> --to <token> [--usd <n>] [--slippage-bps <bps>]
  ton-omniston-ai-guard --version | --help
`;

export async function runCli(argv, io = { out: (s) => process.stdout.write(`${s}\n`), err: (s) => process.stderr.write(`${s}\n`) }, runtimeOptions = {}) {
  const flags = parseCliFlags(argv);
  const sub = flags._[0];

  if (flags.version || flags.v || sub === 'version') {
    io.out(SERVER_INFO.version);
    return 0;
  }
  if (flags.help || flags.h || !sub || sub === 'help') {
    io.out(CLI_HELP.trim());
    return 0;
  }

  try {
    if (sub === 'compare') {
      const res = await handleToolCall(
        'compare_ton_aggregators',
        {
          inputToken: flags.from ?? flags['input-token'],
          outputToken: flags.to ?? flags['output-token'],
          inputAmount: flags.amount !== undefined ? flags.amount : undefined,
          slippageBps: flags['slippage-bps'] !== undefined ? flags['slippage-bps'] : 100,
          live: !flags.offline,
        },
        runtimeOptions,
      );
      io.out(JSON.stringify(res, null, 2));
      return flags.strict && res.result.verdict === 'BLOCK' ? 2 : 0;
    }

    if (sub === 'audit') {
      const token = flags.token ?? flags._[1];
      const res = await handleToolCall(
        'ton_jetton_risk_audit',
        { token, liveLookup: Boolean(flags.live) },
        runtimeOptions,
      );
      io.out(JSON.stringify(res, null, 2));
      return 0;
    }

    if (sub === 'pools') {
      const res = await handleToolCall(
        'stonfi_pool_depth_scan',
        {
          token: flags.token,
          tradeUsd: flags.usd !== undefined ? Number(flags.usd) : 10000,
          limit: flags.limit !== undefined ? Number(flags.limit) : 10,
          sortBy: flags.sort || 'tvl',
        },
        runtimeOptions,
      );
      io.out(JSON.stringify(res, null, 2));
      return 0;
    }

    if (sub === 'redline') {
      const res = await handleToolCall(
        'ton_swap_redline_check',
        {
          offerToken: flags.from ?? flags.offer,
          askToken: flags.to ?? flags.ask,
          amountUsd: flags.usd !== undefined ? Number(flags.usd) : 1000,
          slippageBps: flags['slippage-bps'] !== undefined ? Number(flags['slippage-bps']) : 100,
        },
        runtimeOptions,
      );
      io.out(JSON.stringify(res, null, 2));
      return 0;
    }

    io.err(`Unknown CLI subcommand: ${sub}`);
    return 1;
  } catch (err) {
    io.err(JSON.stringify({ error: err.message }));
    return 1;
  }
}

function writeFrame(obj, mode) {
  const json = JSON.stringify(obj);
  if (mode === 'lsp') {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

function startStdioServer() {
  let buffer = Buffer.alloc(0);

  const processPayload = async (rawStr, mode) => {
    let parsed;
    try {
      parsed = JSON.parse(rawStr);
    } catch {
      writeFrame(
        { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: invalid JSON' } },
        mode,
      );
      return;
    }
    const resp = await handleJsonRpcMessage(parsed);
    if (resp !== null) writeFrame(resp, mode);
  };

  process.stdin.on('data', (chunk) => {
    if (buffer.length + chunk.length > MAX_FRAME_BYTES) {
      writeFrame(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: `Frame exceeded ${MAX_FRAME_BYTES} bytes hard OOM limit` },
        },
        'ndjson',
      );
      buffer = Buffer.alloc(0);
      return;
    }

    buffer = Buffer.concat([buffer, chunk]);

    while (buffer.length > 0) {
      // Detect Content-Length header framing vs newline-delimited JSON
      const headPreview = buffer.subarray(0, 32).toString('utf8');
      if (/^Content-Length:/i.test(headPreview)) {
        const sepIdx = buffer.indexOf('\r\n\r\n');
        if (sepIdx === -1) break;
        const headerText = buffer.subarray(0, sepIdx).toString('utf8');
        const match = headerText.match(/Content-Length:\s*(\d+)/i);
        if (!match) {
          buffer = Buffer.alloc(0);
          break;
        }
        const contentLen = Number(match[1]);
        if (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_FRAME_BYTES) {
          writeFrame(
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32000, message: `Content-Length ${contentLen} exceeds ${MAX_FRAME_BYTES} bytes limit` },
            },
            'lsp',
          );
          buffer = Buffer.alloc(0);
          break;
        }
        const totalNeeded = sepIdx + 4 + contentLen;
        if (buffer.length < totalNeeded) break;
        const body = buffer.subarray(sepIdx + 4, totalNeeded).toString('utf8');
        buffer = buffer.subarray(totalNeeded);
        void processPayload(body, 'lsp');
      } else {
        const nlIdx = buffer.indexOf(0x0a); // '\n'
        if (nlIdx === -1) break;
        const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (line.length > 0) {
          void processPayload(line, 'ndjson');
        }
      }
    }
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cliArgs = process.argv.slice(2);
  if (cliArgs.length > 0 && !cliArgs.includes('--stdio')) {
    runCli(cliArgs).then((code) => {
      process.exitCode = code;
    });
  } else {
    startStdioServer();
  }
}
