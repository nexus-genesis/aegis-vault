/**
 * 任务 12/13（P1-5 / R-P1-5-REVOKE）：MCP 刹车审批 nonce 的持久化/共享防重放存储。
 *
 * 背景：任务 9/10 的已消费审批 nonce 只保存在当前 MCP server 进程的内存 Map，
 * 多实例/重启后可重放同一审批（在审批有效期内）。本模块提供两条共享存储路径：
 *   - `MCP_BRAKE_NONCE_STORE_FILE` 配置后：node:sqlite 文件数据库（同机/共享卷
 *     多实例 + 重启持久化），`BEGIN IMMEDIATE` 事务内清理过期 nonce 并 INSERT
 *     唯一 nonce；重复消费返回 APPROVAL_REPLAYED；不可用/损坏/无 node:sqlite
 *     一律 APPROVAL_STORE_UNAVAILABLE fail-closed。
 *   - `MCP_BRAKE_NONCE_STORE_REDIS_URL` 配置后（任务 13）：通过 ioredis 连接共享
 *     Redis，用服务端 Lua 在一个原子临界区内清理过期 member（ZREMRANGEBYSCORE）
 *     并以 ZADD NX 唯一写入 nonce（score = expiresAt）；返回 REPLAYED 时抛
 *     APPROVAL_REPLAYED；连接失败/超时/返回非法一律 APPROVAL_STORE_UNAVAILABLE
 *     fail-closed，绝不静默退回内存 Map。
 *   - 二者同时配置：歧义配置，fail-closed（preflight 同样拒绝启动）。
 *   - 均未配置：退回当前进程内存 Map（仅本地开发/单实例；生产/严格启动 preflight
 *     强制要求配置其一，缺项拒绝启动）。
 *
 * 诚实边界：
 *   - SQLite 文件解决同机多实例/重启防重放；Redis Lua 解决跨主机多实例（单 key
 *     ZSET 参考实现，所有实例共享同一 key/slot）。
 *   - Redis 路径仅用真实 Lua VM（fengari）+ 内存 Redis 命令模拟器验证脚本语义；
 *     **未连接真实 Redis 服务/集群/哨兵**做持久化（AOF/RDB）、故障切换、超时与
 *     监控演练；生产前需真实 Redis 集成验证。
 *   - 表/ZSET 只保留未过期 nonce（每次消费按 now 清理），不会无限增长；时钟依赖
 *     调用方/实例系统时钟，需保证多实例时钟同步（NTP）。
 *   - 消费发生在验证通过之后、广播/await 之前；Redis 往返期间并发请求由 Redis
 *     单线程原子执行保证只有一个请求能写入成功。
 */
import { createRequire } from 'node:module';
import { consumeBrakeApproval } from './brake-approval.js';

const require = createRequire(import.meta.url);

export const BRAKE_NONCE_REDIS_KEY = 'aegis:mcp:brake:nonce';

/**
 * Redis 服务端 Lua：原子清理过期 member + ZADD NX 唯一消费。
 * KEYS[1] = nonce ZSET key
 * ARGV[1] = now (ms), ARGV[2] = expiresAt (ms), ARGV[3] = nonce
 * 返回 'OK'（首次消费成功）或 'REPLAYED'（nonce 仍有效且已存在）。
 */
export const BRAKE_NONCE_REDIS_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local expiresAt = tonumber(ARGV[2])
local nonce = ARGV[3]
if not now then error('invalid now') end
if not expiresAt then error('invalid expiresAt') end
if expiresAt <= now then error('expiresAt must be in the future') end
if not nonce or nonce == '' then error('missing nonce') end
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
local added = redis.call('ZADD', key, 'NX', ARGV[2], nonce)
local latest = redis.call('ZRANGE', key, -1, -1, 'WITHSCORES')
if latest and latest[2] then
  redis.call('PEXPIREAT', key, string.format('%.0f', tonumber(latest[2]) + 60000))
end
if added == 0 then
  return 'REPLAYED'
end
return 'OK'
`;

function errWithCode(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

/**
 * 使用 SQLite 文件原子消费审批 nonce。
 * @param {string} filePath
 * @param {string} nonce
 * @param {number} expiresAt
 * @param {number} [now]
 */
export function consumeSqliteBrakeApprovalNonce(filePath, nonce, expiresAt, now = Date.now()) {
  const path = typeof filePath === 'string' ? filePath.trim() : '';
  if (!path) {
    throw errWithCode('APPROVAL_STORE_UNAVAILABLE', 'MCP_BRAKE_NONCE_STORE_FILE is empty (fail-closed)');
  }
  let DatabaseSync;
  try {
    ({ DatabaseSync } = require('node:sqlite'));
  } catch {
    throw errWithCode(
      'APPROVAL_STORE_UNAVAILABLE',
      'node:sqlite is unavailable; cannot use MCP_BRAKE_NONCE_STORE_FILE (fail-closed)',
    );
  }
  let db;
  let inTx = false;
  try {
    db = new DatabaseSync(path);
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec(`CREATE TABLE IF NOT EXISTS brake_consumed_nonces (
      nonce TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    )`);
    db.exec('BEGIN IMMEDIATE');
    inTx = true;
    db.prepare('DELETE FROM brake_consumed_nonces WHERE expires_at <= ?').run(now);
    const result = db.prepare(
      'INSERT OR IGNORE INTO brake_consumed_nonces (nonce, expires_at) VALUES (?, ?)',
    ).run(nonce, expiresAt);
    if (Number(result.changes) === 0) {
      db.exec('ROLLBACK');
      inTx = false;
      throw errWithCode('APPROVAL_REPLAYED', 'brake approval nonce has already been used (replay denied)');
    }
    db.exec('COMMIT');
    inTx = false;
    return { ok: true, nonce, expiresAt, store: 'sqlite' };
  } catch (err) {
    if (err?.code === 'APPROVAL_REPLAYED') throw err;
    if (inTx && db) {
      try { db.exec('ROLLBACK'); } catch { /* best-effort */ }
    }
    throw errWithCode(
      'APPROVAL_STORE_UNAVAILABLE',
      `brake nonce store failed (fail-closed): ${err?.message || err}`,
    );
  } finally {
    if (db) {
      try { db.close(); } catch { /* best-effort */ }
    }
  }
}

/**
 * 使用注入的 Redis 风格客户端原子消费审批 nonce（服务端 Lua）。
 * client 契约：`eval(script, numKeys, ...keysAndArgs) -> Promise<string|Buffer>`。
 * @param {{eval: Function}} client
 * @param {string} nonce
 * @param {number} expiresAt
 * @param {number} [now]
 * @param {object} [opts]
 * @param {string} [opts.key]
 */
export async function consumeRedisBrakeApprovalNonce(
  client,
  nonce,
  expiresAt,
  now = Date.now(),
  { key = BRAKE_NONCE_REDIS_KEY } = {},
) {
  if (!client || typeof client.eval !== 'function') {
    throw errWithCode('APPROVAL_STORE_UNAVAILABLE', 'Redis client with eval() is unavailable (fail-closed)');
  }
  if (typeof key !== 'string' || !key.trim()) {
    throw errWithCode('APPROVAL_STORE_UNAVAILABLE', 'Redis nonce store key is empty (fail-closed)');
  }
  if (typeof nonce !== 'string' || nonce.length === 0) {
    throw errWithCode('APPROVAL_INVALID_NONCE', 'approval nonce is required');
  }
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) {
    throw errWithCode('APPROVAL_INVALID_EXPIRY', 'approval expiresAt must be a future epoch millisecond integer');
  }
  let raw;
  try {
    raw = await client.eval(
      BRAKE_NONCE_REDIS_LUA,
      1,
      key,
      String(now),
      String(expiresAt),
      nonce,
    );
  } catch (err) {
    throw errWithCode(
      'APPROVAL_STORE_UNAVAILABLE',
      `brake nonce store failed (fail-closed): ${err?.message || err}`,
    );
  }
  if (Buffer.isBuffer(raw)) raw = raw.toString('utf8');
  if (raw === 'OK') {
    return { ok: true, nonce, expiresAt, store: 'redis' };
  }
  if (raw === 'REPLAYED') {
    throw errWithCode('APPROVAL_REPLAYED', 'brake approval nonce has already been used (replay denied)');
  }
  throw errWithCode(
    'APPROVAL_STORE_UNAVAILABLE',
    'Redis nonce store returned an unexpected response (fail-closed)',
  );
}

// ─── 生产 Redis 客户端（ioredis 懒加载，按 URL 缓存） ───────────────────
const redisClientPromises = new Map(); // url -> Promise<Redis>

async function getRedisClient(url) {
  let pending = redisClientPromises.get(url);
  if (!pending) {
    pending = (async () => {
      let Redis;
      try {
        ({ default: Redis } = await import('ioredis'));
      } catch {
        throw errWithCode(
          'APPROVAL_STORE_UNAVAILABLE',
          'ioredis is unavailable; cannot use MCP_BRAKE_NONCE_STORE_REDIS_URL (fail-closed)',
        );
      }
      const client = new Redis(url, {
        lazyConnect: true,
        maxRetriesPerRequest: 1,
        enableOfflineQueue: false,
        connectTimeout: 3000,
        retryStrategy: (times) => (times > 1 ? null : 100),
      });
      // 必须监听 error，避免无监听器触发 unhandled error；错误在执行路径上 fail-closed。
      client.on('error', () => {});
      try {
        await client.connect();
      } catch (err) {
        try { client.disconnect(); } catch { /* best-effort */ }
        throw errWithCode(
          'APPROVAL_STORE_UNAVAILABLE',
          `Redis nonce store connection failed (fail-closed): ${err?.message || err}`,
        );
      }
      return client;
    })();
    redisClientPromises.set(url, pending);
    pending.catch(() => {
      if (redisClientPromises.get(url) === pending) redisClientPromises.delete(url);
    });
  }
  return pending;
}

function dropRedisClient(url) {
  const pending = redisClientPromises.get(url);
  if (!pending) return;
  redisClientPromises.delete(url);
  pending
    .then((client) => { try { client.disconnect(); } catch { /* best-effort */ } })
    .catch(() => {});
}

/** 测试辅助：断开并清空所有缓存的 Redis 客户端。 */
export function __resetBrakeRedisClientsForTest() {
  for (const url of [...redisClientPromises.keys()]) {
    dropRedisClient(url);
  }
}

/**
 * 统一消费入口（异步）：
 *   - 配置 MCP_BRAKE_NONCE_STORE_REDIS_URL → Redis Lua；
 *   - 配置 MCP_BRAKE_NONCE_STORE_FILE → SQLite；
 *   - 同时配置 → 歧义配置 fail-closed；
 *   - 均未配置 → 进程内存 Map（仅本地开发）。
 * @param {object} params
 * @param {string} params.nonce
 * @param {number} params.expiresAt
 * @param {number} [params.now]
 * @param {Record<string, string|undefined>} [params.env]
 * @param {Map<string, number>} [params.memoryStore]
 * @param {{eval: Function}} [params.redisClient] 测试/嵌入时注入客户端
 */
export async function consumeBrakeApprovalNonce({
  nonce,
  expiresAt,
  now = Date.now(),
  env = process.env,
  memoryStore,
  redisClient,
} = {}) {
  const file = typeof env?.MCP_BRAKE_NONCE_STORE_FILE === 'string'
    ? env.MCP_BRAKE_NONCE_STORE_FILE.trim()
    : '';
  const redisUrl = typeof env?.MCP_BRAKE_NONCE_STORE_REDIS_URL === 'string'
    ? env.MCP_BRAKE_NONCE_STORE_REDIS_URL.trim()
    : '';
  if (file && redisUrl) {
    throw errWithCode(
      'APPROVAL_STORE_UNAVAILABLE',
      'both MCP_BRAKE_NONCE_STORE_FILE and MCP_BRAKE_NONCE_STORE_REDIS_URL are configured (ambiguous, fail-closed)',
    );
  }
  if (redisUrl || redisClient) {
    let client = redisClient;
    if (!client) {
      client = await getRedisClient(redisUrl);
    }
    try {
      return await consumeRedisBrakeApprovalNonce(client, nonce, expiresAt, now);
    } catch (err) {
      if (!redisClient) dropRedisClient(redisUrl);
      throw err;
    }
  }
  if (file) {
    return consumeSqliteBrakeApprovalNonce(file, nonce, expiresAt, now);
  }
  const res = consumeBrakeApproval(nonce, expiresAt, memoryStore, now);
  return { ...res, store: 'memory' };
}

export default {
  BRAKE_NONCE_REDIS_KEY,
  BRAKE_NONCE_REDIS_LUA,
  consumeSqliteBrakeApprovalNonce,
  consumeRedisBrakeApprovalNonce,
  consumeBrakeApprovalNonce,
  __resetBrakeRedisClientsForTest,
};
