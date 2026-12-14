#!/usr/bin/env node
/**
 * x402 链上结算数据集的生成器。
 *
 * 输出严格符合 dataset/x402-onchain.schema.json 的 JSON，并在写盘前用 ajv 自校验，
 * 不合规直接退出非零 —— 这样 CI 里的失败是"数据不可信"，而不是"脚本报错"。
 *
 * 口径要点（对外引用前必须一起引用这些限制）：
 *   1. AuthorizationUsed 不是 x402 专属事件，其它协议也在发，所以全局数字是【上限】。
 *   2. USDC Transfer 是精确计数，但不是 x402 专属，只能当分母，不能当 x402 成交量。
 *   3. 每个测量项按自己的采样块区间外推（rate.perDay），samples 里保留了逐段计数，
 *      读者可以自己判断波动，不必相信单点外推。
 *   4. 全局 Transfer 日志量很大，默认只取最近若干段（--transfer-chunks），
 *      覆盖范围由 samples 明确暴露，不假装覆盖整个窗口。
 *
 * 用法：
 *   node scripts/x402-dataset.mjs                      # 24 小时窗口，写 dataset/x402-onchain.json
 *   node scripts/x402-dataset.mjs --hours=6 --stdout
 *   node scripts/x402-dataset.mjs --transfer-chunks=0  # 跳过分母测量
 */
import { keccak_256 } from '@noble/hashes/sha3.js';
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

const SCHEMA_PATH = new URL('../dataset/x402-onchain.schema.json', import.meta.url);
const DEFAULT_OUT = new URL('../dataset/x402-onchain.json', import.meta.url);

const RPC_CANDIDATES = [
  'https://base-rpc.publicnode.com',
  'https://base.llamarpc.com',
  'https://1rpc.io/base',
  'https://mainnet.base.org',
];
const CHAIN_ID = 8453;
const CHAIN_NAME = 'Base';
const BLOCK_TIME_SECONDS = 2;
const BLOCKS_PER_HOUR = Math.round(3600 / BLOCK_TIME_SECONDS);
const BLOCKS_PER_DAY = Math.round(86400 / BLOCK_TIME_SECONDS);
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const USDC_DECIMALS = 6;
// 公共 RPC 对 eth_getLogs 的块区间有上限（实测 publicnode 为 50000），留足余量
const MAX_CHUNK_BLOCKS = 40000;

const METHOD_VERSION = '2026-12-14.1';
const SCHEMA_VERSION = '1.0.0';
const GENERATOR = { name: 'x402-dataset', version: '1.0.0' };

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const hit = args.find((a) => a.startsWith(`--${name}=`));
  return hit ? Number(hit.split('=')[1]) : fallback;
};
const hours = flag('hours', 24);
const chunkBlocks = Math.min(flag('chunk-blocks', BLOCKS_PER_HOUR), MAX_CHUNK_BLOCKS);
const transferChunkCount = flag('transfer-chunks', 3);
const toStdout = args.includes('--stdout');
const outArg = args.find((a) => a.startsWith('--out='));

// --validate-only：只校验已提交的数据文件，不访问网络，用于 CI 的快速门禁
if (args.includes('--validate-only')) {
  const ajvCheck = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajvCheck);
  const validateCommitted = ajvCheck.compile(JSON.parse(readFileSync(SCHEMA_PATH, 'utf8')));
  const committed = JSON.parse(readFileSync(fileURLToPath(DEFAULT_OUT), 'utf8'));
  if (!validateCommitted(committed)) {
    console.error('[dataset] committed dataset does NOT match schema');
    console.error(JSON.stringify(validateCommitted.errors, null, 2));
    process.exit(1);
  }
  console.error(`[dataset] committed dataset OK (schema v${committed.schemaVersion}, method ${committed.methodVersion})`);
  process.exit(0);
}

const topic0 = (sig) => '0x' + Buffer.from(keccak_256(new TextEncoder().encode(sig))).toString('hex');
const AUTH_USED = { signature: 'AuthorizationUsed(address,bytes32)', topic0: topic0('AuthorizationUsed(address,bytes32)') };
const TRANSFER = { signature: 'Transfer(address,address,uint256)', topic0: topic0('Transfer(address,address,uint256)') };

const hex = (n) => '0x' + n.toString(16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rpc(url, method, params) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(30000),
  });
  const payload = await res.json();
  if (payload.error) throw new Error(JSON.stringify(payload.error));
  return payload.result;
}

async function pickRpc() {
  for (const url of RPC_CANDIDATES) {
    try {
      return { url, latest: parseInt(await rpc(url, 'eth_blockNumber', []), 16) };
    } catch {
      continue;
    }
  }
  throw new Error('no reachable Base RPC');
}

/** 把窗口切成分块，返回 [{fromBlock,toBlock}] */
function planChunks(fromBlock, toBlock, size) {
  const out = [];
  for (let s = fromBlock; s <= toBlock; s += size) {
    out.push({ fromBlock: s, toBlock: Math.min(s + size - 1, toBlock) });
  }
  return out;
}

/**
 * eth_getLogs 的二分重试。
 * 公共 RPC 除了限块区间，还限单次返回条数（publicnode 实测 20000 条），
 * 而全局 Transfer 在繁忙时段很容易撞到条数上限，所以遇到上限就把区间对半拆开再取。
 */
async function getLogsAdaptive(rpcUrl, event, fromBlock, toBlock) {
  try {
    return await rpc(rpcUrl, 'eth_getLogs', [
      { address: USDC, fromBlock: hex(fromBlock), toBlock: hex(toBlock), topics: [event.topic0] },
    ]);
  } catch (err) {
    const msg = String(err?.message || '');
    const tooMany = msg.includes('max results') || msg.includes('exceed') || msg.includes('too many');
    if (tooMany && toBlock > fromBlock) {
      const mid = Math.floor((fromBlock + toBlock) / 2);
      await sleep(500);
      const left = await getLogsAdaptive(rpcUrl, event, fromBlock, mid);
      await sleep(500);
      const right = await getLogsAdaptive(rpcUrl, event, mid + 1, toBlock);
      return left.concat(right);
    }
    throw err;
  }
}

/** 对一组分块统计某个事件的日志数，并按 actorTopic 去重地址 */
async function measure(rpcUrl, event, chunks, actorTopic) {
  const samples = [];
  const actors = new Set();
  let count = 0;
  for (const c of chunks) {
    const logs = await getLogsAdaptive(rpcUrl, event, c.fromBlock, c.toBlock);
    samples.push({ fromBlock: c.fromBlock, toBlock: c.toBlock, count: logs.length });
    count += logs.length;
    if (actorTopic) {
      for (const l of logs) {
        const t = l.topics[actorTopic];
        if (t) actors.add('0x' + t.slice(26));
      }
    }
    await sleep(800); // 公共 RPC 限速，宁可慢也不要 429
  }
  return { samples, count, uniqueActors: actorTopic ? actors.size : null };
}

function rateOf(samples, chunkSize) {
  const blocks = samples.reduce((n, s) => n + (s.toBlock - s.fromBlock + 1), 0);
  const count = samples.reduce((n, s) => n + s.count, 0);
  const perDay = (c, b) => Math.round((c / Math.max(1, b)) * BLOCKS_PER_DAY);
  const counts = samples.map((s) => s.count);
  const fullChunks = samples.filter((s) => s.toBlock - s.fromBlock + 1 === chunkSize).map((s) => s.count);
  // 分块波动只在等长分块之间可比，末尾不完整的分块不参与 min/max
  const pool = fullChunks.length ? fullChunks : counts;
  return {
    perDay: perDay(count, blocks),
    perMonth: perDay(count, blocks) * 30,
    perDayChunkMin: perDay(Math.min(...pool), chunkSize),
    perDayChunkMax: perDay(Math.max(...pool), chunkSize),
  };
}

const { url: rpcUrl, latest } = await pickRpc();
const windowBlocks = hours * BLOCKS_PER_HOUR;
const fromBlock = Math.max(0, latest - windowBlocks + 1);
const allChunks = planChunks(fromBlock, latest, chunkBlocks);

console.error(`[dataset] rpc=${rpcUrl} window=${hours}h (${allChunks.length} chunks × ${chunkBlocks} blocks)`);

// 1) 全局 EIP-3009 授权：整窗口，作为 x402 结算吞吐的上限
const auth = await measure(rpcUrl, AUTH_USED, allChunks, 1);
console.error(`[dataset] AuthorizationUsed=${auth.count} unique=${auth.uniqueActors}`);

// 2) 全局 USDC Transfer：只取最近若干分块作为分母，覆盖范围由 samples 暴露
const transferChunksWanted = Math.max(0, Math.min(transferChunkCount, allChunks.length));
const transferChunks = transferChunksWanted ? allChunks.slice(-transferChunksWanted) : [];
const xfer = transferChunks.length ? await measure(rpcUrl, TRANSFER, transferChunks, 1) : null;
if (xfer) console.error(`[dataset] USDC Transfer=${xfer.count} (${transferChunks.length} chunks)`);

const measurements = [
  {
    id: 'eip3009-global',
    label: 'EIP-3009 AuthorizationUsed (global)',
    scope: 'global',
    event: AUTH_USED,
    actor: { topicIndex: 1, role: 'authorizer' },
    count: auth.count,
    uniqueActors: auth.uniqueActors,
    samples: auth.samples,
    rate: rateOf(auth.samples, chunkBlocks),
    bound: 'upper',
    rationale:
      'Any contract or relayer using EIP-3009 emits this event, so it bounds x402 settlement throughput from above rather than counting x402 calls.',
  },
];

if (xfer) {
  measurements.push({
    id: 'usdc-transfers-global',
    label: 'USDC Transfer (global, recent sub-range)',
    scope: 'global',
    event: TRANSFER,
    actor: { topicIndex: 1, role: 'sender' },
    count: xfer.count,
    uniqueActors: xfer.uniqueActors,
    samples: xfer.samples,
    rate: rateOf(xfer.samples, chunkBlocks),
    bound: 'exact',
    rationale:
      'All USDC movement on Base in the sampled sub-range, used as the denominator. It covers only the recent chunks listed in samples and is not x402-specific.',
  });
}

const derived = {
  ratios: [],
  note: xfer
    ? 'Ratio uses an upper-bound numerator over an exact denominator, so the ratio is itself an upper bound.'
    : 'Transfer denominator was skipped for this run, so no cross-measurement ratio is published.',
};
if (xfer) {
  derived.ratios.push({
    id: 'eip3009-share-of-usdc-transfers',
    numerator: 'eip3009-global',
    denominator: 'usdc-transfers-global',
    // 两个测量项的采样覆盖范围不同，这里按各自速率相除，而不是直接拿原始计数相除
    value: Number(((measurements[0].rate.perDay / Math.max(1, measurements[1].rate.perDay)) * 100).toFixed(2)),
    unit: 'percent',
  });
}

const doc = {
  schemaVersion: SCHEMA_VERSION,
  methodVersion: METHOD_VERSION,
  measuredAt: new Date().toISOString(),
  license: 'MIT',
  generator: { ...GENERATOR, runId: process.env.GITHUB_RUN_ID || null },
  chain: { id: CHAIN_ID, name: CHAIN_NAME, blockTimeSeconds: BLOCK_TIME_SECONDS, blocksPerDay: BLOCKS_PER_DAY },
  window: {
    fromBlock,
    toBlock: latest,
    blocks: latest - fromBlock + 1,
    approxMinutes: Math.round(((latest - fromBlock + 1) * BLOCK_TIME_SECONDS) / 60),
    chunkBlocks,
    rpc: rpcUrl,
  },
  tokens: [{ symbol: 'USDC', address: USDC, decimals: USDC_DECIMALS }],
  measurements,
  derived,
  sellers: [],
  caveats: [
    'AuthorizationUsed is not an x402-specific event; other protocols on Base emit it as well, so every global figure here is an upper bound, not an x402 count.',
    'A single window is noisy. perDayChunkMin and perDayChunkMax show the spread implied by the least and most active full chunk; quote the range, not the point estimate.',
    'The Transfer denominator covers only the sub-range listed in its samples, which is shorter than the top-level window; do not divide raw counts across measurements.',
    'Per-seller figures, when present, come from USDC transfers to a manifest payTo address and therefore include any non-x402 transfers to that address.',
  ],
  reproduce: {
    command: `node scripts/x402-dataset.mjs --hours=${hours} --chunk-blocks=${chunkBlocks} --transfer-chunks=${transferChunksWanted}`,
    requires: ['Node.js >= 20', 'a reachable Base mainnet RPC', 'npm install (ajv, ajv-formats, @noble/hashes)'],
    notes: 'Public RPC providers cap eth_getLogs block ranges, so the window is polled in chunkBlocks-sized sub-ranges recorded in every samples entry.',
  },
};

// 写盘前自校验：数据不合规就不该被发布
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
const schema = JSON.parse(readFileSync(SCHEMA_PATH, 'utf8'));
const validate = ajv.compile(schema);
if (!validate(doc)) {
  console.error('[dataset] schema validation FAILED');
  console.error(JSON.stringify(validate.errors, null, 2));
  process.exit(1);
}

const json = JSON.stringify(doc, null, 2) + '\n';
if (toStdout) {
  process.stdout.write(json);
} else {
  const target = outArg ? outArg.slice('--out='.length) : fileURLToPath(DEFAULT_OUT);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, json);
  console.error(`[dataset] wrote ${target} (schema v${SCHEMA_VERSION}, method ${METHOD_VERSION})`);
}
