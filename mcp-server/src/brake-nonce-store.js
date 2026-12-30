/**
 * 任务 12（P1-5 / R-P1-5-REVOKE）：MCP 刹车审批 nonce 的持久化/共享防重放存储。
 *
 * 背景：任务 9/10 的已消费审批 nonce 只保存在当前 MCP server 进程的内存 Map，
 * 多实例/重启后可重放同一审批（在审批有效期内）。本模块提供：
 *   - `MCP_BRAKE_NONCE_STORE_FILE` 配置后：使用 node:sqlite 文件数据库
 *     （同机/共享卷多实例 + 重启持久化）在 `BEGIN IMMEDIATE` 事务内清理过期
 *     nonce 并 INSERT 非空唯一 nonce；并发/重复消费返回 APPROVAL_REPLAYED；
 *     数据库不可用/损坏/无 node:sqlite 一律 APPROVAL_STORE_UNAVAILABLE fail-closed，
 *     绝不静默退回内存 Map。
 *   - 未配置该 env 时：保留当前进程内存 Map（仅本地开发/单实例；生产/严格启动
 *     preflight 会强制要求 MCP_BRAKE_NONCE_STORE_FILE，缺项拒绝启动）。
 *
 * 诚实边界：
 *   - SQLite 文件仅解决同机多实例/重启防重放；跨主机多实例需共享 Redis/DB 或
 *     共享 POSIX 文件系统（不在弱一致网络文件系统上部署）。跨主机集中式 nonce
 *     存储适配器尚未实现；生产跨主机需前置单实例审批网关或接入共享存储实现同一
 *     consume 契约。
 *   - 表只保留未过期 nonce（每次消费按 now 清理 expires_at <= now），不会无限增长；
 *     时钟依赖本机/共享时钟，需保证多实例时钟同步。
 */
import { createRequire } from 'node:module';
import { consumeBrakeApproval } from './brake-approval.js';

const require = createRequire(import.meta.url);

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
 * 统一消费入口：配置 MCP_BRAKE_NONCE_STORE_FILE 时用 SQLite，否则回退到内存 Map。
 * @param {object} params
 * @param {string} params.nonce
 * @param {number} params.expiresAt
 * @param {number} [params.now]
 * @param {Record<string, string|undefined>} [params.env]
 * @param {Map<string, number>} [params.memoryStore]
 */
export function consumeBrakeApprovalNonce({
  nonce,
  expiresAt,
  now = Date.now(),
  env = process.env,
  memoryStore,
} = {}) {
  const file = typeof env?.MCP_BRAKE_NONCE_STORE_FILE === 'string'
    ? env.MCP_BRAKE_NONCE_STORE_FILE.trim()
    : '';
  if (file) {
    return consumeSqliteBrakeApprovalNonce(file, nonce, expiresAt, now);
  }
  const res = consumeBrakeApproval(nonce, expiresAt, memoryStore, now);
  return { ...res, store: 'memory' };
}

export default {
  consumeSqliteBrakeApprovalNonce,
  consumeBrakeApprovalNonce,
};
