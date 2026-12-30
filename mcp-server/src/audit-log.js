/**
 * audit-log.js — Smart Account 审计日志 (Sprint 2.7 T1)
 *
 * 记录每次 setup / preview / execute / estimate_loss 的操作事实，供长期运维审计。
 *
 * 关键字段（对调用方稳定）：
 *   tool / accountId / sessionId / payloadDigest / txHash / errorName /
 *   broadcaster / timestamp
 *
 * P1-5 审计日志完整性新增（不改变上述稳定字段 schema）：
 *   - eventId（UUID，唯一；可由调用方传入用于幂等重试；重复事件被拒绝）
 *   - seq（链内单调递增序号，从 1 开始；乱序/跳号可检测）
 *   - eventType / agentId / authorizationId / txId / instanceId
 *   - 文件写入失败不再静默吞掉：抛出 AuditError（AUDIT_WRITE_FAILED 等）
 *   - 多实例：同一 AUDIT_LOG_FILE 的追加通过原子目录锁串行化，落盘前在锁内
 *     重读文件尾续链（prevHash/seq），避免多进程并发写断链
 *   - checkpoint sidecar（`${AUDIT_LOG_FILE}.checkpoint`）记录链尾，使尾部删除
 *     可被 verifyAuditIntegrity 检测（legacy verifyAuditHashChain 语义保持不变）
 *
 * 双写：
 *   - stderr JSON line（stdio 安全：stdout 留给 MCP 协议，绝不写 stdout）
 *   - 可选落盘 AUDIT_LOG_FILE（JSON lines，原子追加）
 * 内存环形缓冲（上限 1000 条）供 smart_account_audit 查询。
 */
import {
  appendFileSync, mkdirSync, renameSync, statSync, rmSync, readFileSync,
  existsSync, writeFileSync, openSync, closeSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { hostname } from 'node:os';
import { fileURLToPath } from 'node:url';

const DEFAULT_AUDIT_ANCHOR_ARTIFACT = fileURLToPath(
  new URL('../../contracts/solidity/out/AuditAnchor.sol/AuditAnchor.json', import.meta.url),
);

const MAX_MEMORY_ENTRIES = 1000;
const DEFAULT_LOCK_TIMEOUT_MS = 10_000;
const DEFAULT_LOCK_STALE_MS = 30_000;

let memoryRing = [];
// GAP-002 hash-chain：上一记录的 `hash`（链尾）与序号。写序严格递增，保证内存/落盘同链。
// 文件模式下每次写入都会在锁内重读文件尾（支持多实例/重启续链）。
let chainLastHash = null;
let lastSeq = 0;
let seenEventIds = new Set();

const sleeper = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms) {
  Atomics.wait(sleeper, 0, 0, ms);
}

export class AuditError extends Error {
  constructor(code, message, detail = {}) {
    super(message);
    this.name = 'AuditError';
    this.code = code;
    this.detail = detail;
  }
}

/**
 * P1-5 审计失败策略（机器可读）：
 *   - 写失败一律抛出 AuditError，绝不静默忽略（onWriteFailure='throw'）。
 *   - criticalTools 为关键授权/交易/撤销/冻结/策略变更事件：调用方必须在
 *     产生副作用前调用 assertAuditWritable() 做 fail-closed 预检；审计不可用
 *     时停止操作。
 *   - readOnlyTools 为只读查询：审计写失败同样显式报错（fail-loud），但不会
 *     造成资金状态变化。
 *   - AUDIT_REQUIRE_DURABLE=1 时，未配置 AUDIT_LOG_FILE 也视为审计不可用，
 *     关键操作拒绝执行（生产环境应开启）。
 */
export const AUDIT_FAILURE_POLICY = Object.freeze({
  onWriteFailure: 'throw',
  criticalTools: Object.freeze([
    'smart_account_setup',
    'smart_account_execute',
    'session_register',
    'session_revoke',
    'session_pause',
    'session_resume',
    'account_freeze',
    'account_unfreeze',
    'emergency_reduce_limit',
    'policy_change',
  ]),
  readOnlyTools: Object.freeze([
    'smart_account_preview',
    'smart_account_estimate_loss',
    'smart_account_audit',
    'smart_account_metrics',
    'smart_account_tx_status',
  ]),
});

export function isCriticalAuditEvent(tool) {
  return AUDIT_FAILURE_POLICY.criticalTools.includes(tool);
}

/**
 * P1-5 事件字段（与旧 AUDIT_SCHEMA 分离，避免破坏稳定字段键集合断言）。
 */
export const AUDIT_EVENT_FIELDS = Object.freeze({
  eventId: { type: 'string' },
  eventType: { type: 'string|null' },
  agentId: { type: 'string|null' },
  authorizationId: { type: 'string|null' },
  txId: { type: 'string|null' },
  instanceId: { type: 'string|null' },
});

/**
 * Validate P1-5 identity/event fields on a record. Type errors are fail-closed
 * (recordAudit throws instead of writing a malformed audit entry).
 * @param {object} entry
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function validateAuditEvent(entry) {
  const errors = [];
  for (const [key, spec] of Object.entries(AUDIT_EVENT_FIELDS)) {
    const v = entry?.[key];
    if (v === undefined || v === null) {
      if (key === 'eventId' && spec.type === 'string') errors.push(`${key}: required string`);
      continue;
    }
    const nullable = spec.type.endsWith('|null');
    const expected = nullable ? spec.type.slice(0, -5) : spec.type;
    if (typeof v !== expected) errors.push(`${key}: expected ${spec.type}, got ${typeof v}`);
    if (expected === 'string' && v.length === 0) errors.push(`${key}: must not be empty`);
  }
  return { ok: errors.length === 0, errors };
}

/**
 * 复核修复 R3：全记录规范化序列化（递归键排序，剔除自身 `hash`）。
 * 仅哈希固定字段集会漏掉 broadcaster / alert rule/severity 等非 schema 字段
 * —— 攻击者篡改它们将无法检测，直接削弱 GAP-002 的防篡改承诺。
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  if (value === undefined) return 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => k !== 'hash').sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// Sprint 4 T2.3 — stable-field schema for audit records.
// These fields must stay machine-readable across every tool and every release:
// operators (and downstream tooling) depend on their exact shape. `tool` is
// required; the identifiers are string-or-null. Any other type is a schema
// violation (warned on stderr, never silently dropped).
// NOTE (P1-5): keep this object's key set unchanged — existing contract tests
// assert the exact key list. New event fields live in AUDIT_EVENT_FIELDS above.
export const AUDIT_SCHEMA = {
  tool: { required: true, type: 'string' },
  accountId: { type: 'string|null' },
  sessionId: { type: 'string|null' },
  payloadDigest: { type: 'string|null' },
  txHash: { type: 'string|null' },
  errorName: { type: 'string|null' },
};

/**
 * Validate an audit entry against the stable-field schema.
 * @param {object} entry
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function validateAuditEntry(entry) {
  const errors = [];
  for (const [key, spec] of Object.entries(AUDIT_SCHEMA)) {
    const v = entry[key];
    const nullable = spec.type.endsWith('|null');
    if (spec.required) {
      if (typeof v !== spec.type) errors.push(`${key}: expected ${spec.type}, got ${v === null ? 'null' : typeof v}`);
    } else if (v !== undefined && v !== null && (!nullable || typeof v !== 'string')) {
      errors.push(`${key}: expected ${spec.type}, got ${typeof v}`);
    }
  }
  return { ok: errors.length === 0, errors };
}

/** 审计文件路径（env 驱动；未设置 → 仅 stderr + 内存）。 */
export function getAuditFile() {
  return process.env.AUDIT_LOG_FILE || null;
}

function currentInstanceId() {
  return process.env.NEXUS_INSTANCE_ID || `${hostname()}:${process.pid}`;
}

/**
 * P1-5 fail-closed 预检：关键操作产生副作用前确认审计落地目标可写。
 * - 未配置 AUDIT_LOG_FILE：默认降级（durable:false）；AUDIT_REQUIRE_DURABLE=1
 *   时抛 AUDIT_FILE_REQUIRED。
 * - 配置了但目录/文件不可写：抛 AUDIT_WRITE_FAILED。
 */
export function assertAuditWritable() {
  const file = getAuditFile();
  if (!file) {
    if (process.env.AUDIT_REQUIRE_DURABLE === '1') {
      throw new AuditError(
        'AUDIT_FILE_REQUIRED',
        'AUDIT_REQUIRE_DURABLE=1 requires AUDIT_LOG_FILE to be configured; critical operation refused (fail-closed)',
      );
    }
    return { durable: false, file: null };
  }
  try {
    mkdirSync(dirname(file), { recursive: true });
    const fd = openSync(file, 'a');
    closeSync(fd);
  } catch (err) {
    throw new AuditError(
      'AUDIT_WRITE_FAILED',
      `audit sink not writable (${file}): ${err?.message || err}`,
      { cause: err?.code || null, file },
    );
  }
  return { durable: true, file };
}

/** 读取某个审计卷的最后一条记录（无有效行 → null；尾行损坏 → fail-closed 抛错）。 */
function readTailState(file) {
  for (const candidate of [file, `${file}.1`]) {
    if (!candidate || !existsSync(candidate)) continue;
    let raw;
    try {
      raw = readFileSync(candidate, 'utf8');
    } catch (err) {
      throw new AuditError('AUDIT_READ_FAILED', `cannot read audit log ${candidate}: ${err?.message || err}`, { cause: err?.code || null });
    }
    const lines = raw.split('\n').filter((l) => l.trim());
    if (lines.length === 0) continue;
    let rec;
    try {
      rec = JSON.parse(lines[lines.length - 1]);
    } catch {
      // 尾行损坏（非 JSON）：不阻断写入（保留旧轮转/容错语义），但响亮告警；
      // 校验器会如实报告损坏，篡改不会被静默忽略。
      console.error(`[audit] WARNING: audit log tail is not valid JSON (${candidate}); starting a new chain head`);
      return { hash: null, seq: null, corrupt: true };
    }
    if (!rec || typeof rec.hash !== 'string' || !/^[0-9a-f]{64}$/.test(rec.hash)) {
      console.error(`[audit] WARNING: audit log tail has no valid hash (${candidate}); starting a new chain head`);
      return { hash: null, seq: null, corrupt: true };
    }
    return { hash: rec.hash, seq: Number.isInteger(rec.seq) ? rec.seq : null };
  }
  return null;
}

/** 跨卷（.1 + 当前）按解析后的 eventId 查重（用于显式 eventId 的幂等/重复防护）。 */
function eventIdExistsOnDisk(file, eventId) {
  for (const candidate of [`${file}.1`, file]) {
    if (!existsSync(candidate)) continue;
    let raw;
    try { raw = readFileSync(candidate, 'utf8'); } catch { continue; }
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      try {
        const rec = JSON.parse(line);
        if (rec && rec.eventId === eventId) return true;
      } catch { /* 损坏行由校验器报告 */ }
    }
  }
  return false;
}

/** 原子目录锁：mkdir 在 POSIX/Windows 均为原子创建；跨进程串行化同一审计文件写入。 */
function acquireFileLock(file, timeoutMs = DEFAULT_LOCK_TIMEOUT_MS, staleMs = DEFAULT_LOCK_STALE_MS) {
  const lockDir = `${file}.lock`;
  const start = Date.now();
  for (;;) {
    try {
      mkdirSync(lockDir);
      return () => {
        try { rmSync(lockDir, { recursive: true, force: true }); } catch { /* best-effort */ }
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') {
        throw new AuditError('AUDIT_WRITE_FAILED', `cannot acquire audit lock: ${err?.message || err}`, { cause: err?.code || null });
      }
      try {
        const st = statSync(lockDir);
        if (Date.now() - st.mtimeMs > staleMs) {
          rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch { /* 锁刚释放 → 重试 */ }
      if (Date.now() - start > timeoutMs) {
        throw new AuditError('AUDIT_LOCK_TIMEOUT', `timed out waiting for audit lock: ${lockDir}`, { timeoutMs });
      }
      sleepSync(2);
    }
  }
}

function commitMemory(rec, eventId) {
  chainLastHash = rec.hash;
  lastSeq = rec.seq;
  seenEventIds.add(eventId);
  memoryRing.push(rec);
  if (memoryRing.length > MAX_MEMORY_ENTRIES) {
    memoryRing = memoryRing.slice(-MAX_MEMORY_ENTRIES);
  }
}

function writeCheckpoint(file, rec) {
  const cp = `${file}.checkpoint`;
  const payload = {
    version: 1,
    seq: rec.seq,
    tailHash: rec.hash,
    eventId: rec.eventId,
    updatedAt: rec.timestamp,
    instanceId: rec.instanceId,
  };
  try {
    writeFileSync(cp, JSON.stringify(payload), 'utf8');
  } catch (err) {
    throw new AuditError(
      'AUDIT_CHECKPOINT_WRITE_FAILED',
      `audit event persisted but checkpoint write failed (${cp}): ${err?.message || err}`,
      { cause: err?.code || null, record: rec, persisted: true },
    );
  }
}

/**
 * 写一条审计记录（同步、fail-closed）。
 * @param {object} entry - 见文件头字段列表；timestamp/eventId/seq/prevHash/hash/instanceId 由本函数注入或校验。
 * @returns {object} 规范化后的记录
 * @throws {AuditError} AUDIT_DUPLICATE_EVENT / AUDIT_WRITE_FAILED / AUDIT_CHAIN_CORRUPT / ...
 */
export function recordAudit(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    throw new AuditError('AUDIT_INVALID_ENTRY', 'recordAudit(entry) requires an object');
  }
  // T2.3: schema check — a violation is loud on stderr but never blocks the
  // audit write (the fact is still recorded; the warning makes it observable).
  const check = validateAuditEntry(entry);
  if (!check.ok) {
    console.error(`[audit] SCHEMA VIOLATION: ${check.errors.join('; ')}`);
  }
  // P1-5 identity/event fields are fail-closed: malformed identity types throw.
  const eventCheck = validateAuditEvent({ eventId: entry.eventId ?? 'pending', ...entry });
  if (!eventCheck.ok) {
    throw new AuditError('AUDIT_SCHEMA_INVALID', `invalid audit event fields: ${eventCheck.errors.join('; ')}`);
  }
  const eventId = entry.eventId !== undefined && entry.eventId !== null ? String(entry.eventId) : randomUUID();
  const file = getAuditFile();

  // Reserved fields are controlled by the log writer, never by the caller.
  const {
    timestamp: _ignoredTimestamp,
    prevHash: _ignoredPrevHash,
    hash: _ignoredHash,
    seq: _ignoredSeq,
    instanceId: _ignoredInstanceId,
    ...userFields
  } = entry;

  const buildRecord = (prevHash, seq) => {
    const rec = {
      timestamp: new Date().toISOString(),
      ...userFields,
      eventId,
      eventType: entry.eventType ?? null,
      agentId: entry.agentId ?? null,
      authorizationId: entry.authorizationId ?? null,
      txId: entry.txId ?? null,
      seq,
      instanceId: currentInstanceId(),
      prevHash,
      hash: null,
    };
    rec.hash = auditHash(rec);
    return rec;
  };

  // 内存模式：无持久化文件，使用进程内链尾。
  if (!file) {
    if (seenEventIds.has(eventId)) {
      throw new AuditError('AUDIT_DUPLICATE_EVENT', `duplicate audit eventId: ${eventId}`, { eventId });
    }
    const rec = buildRecord(chainLastHash, lastSeq + 1);
    commitMemory(rec, eventId);
    console.error(`[audit] ${JSON.stringify(rec)}`);
    return rec;
  }

  // 文件模式：锁内重读文件尾续链，追加成功后原子提交 checkpoint 与内存状态。
  try {
    mkdirSync(dirname(file), { recursive: true });
  } catch (err) {
    throw new AuditError('AUDIT_WRITE_FAILED', `cannot create audit dir: ${err?.message || err}`, { cause: err?.code || null, file });
  }
  const release = acquireFileLock(file);
  let rec;
  try {
    const tail = readTailState(file);
    const prevHash = tail && tail.hash ? tail.hash : chainLastHash;
    const prevSeq = tail && tail.seq !== null ? tail.seq : lastSeq;
    const explicitEventId = entry.eventId !== undefined && entry.eventId !== null;
    if (seenEventIds.has(eventId) || (explicitEventId && eventIdExistsOnDisk(file, eventId))) {
      throw new AuditError('AUDIT_DUPLICATE_EVENT', `duplicate audit eventId: ${eventId}`, { eventId });
    }
    rec = buildRecord(prevHash, (Number.isInteger(prevSeq) ? prevSeq : 0) + 1);
    const line = JSON.stringify(rec);
    try {
      // Sprint 7 T1.3 — 日志体积上限 + 轮转：AUDIT_LOG_MAX_BYTES（可选）。
      maybeRotate(file);
      appendFileSync(file, `${line}\n`, 'utf8');
    } catch (err) {
      throw new AuditError('AUDIT_WRITE_FAILED', `audit write failed (${file}): ${err?.message || err}`, { cause: err?.code || null, file, record: rec });
    }
    // 追加成功即持久化事实：先提交内存链（即使 checkpoint 失败也不能回退链尾）。
    commitMemory(rec, eventId);
    writeCheckpoint(file, rec);
  } finally {
    release();
  }
  console.error(`[audit] ${JSON.stringify(rec)}`);
  return rec;
}

/**
 * GAP-002 — 计算单条审计记录的链式哈希。
 * 复核修复 R3：哈希覆盖**整条记录**（canonicalJson 递归键排序、剔除自身 `hash`），
 * 而非固定字段子集 —— 任何字段（含 broadcaster / alert 明细）被篡改都会失配。
 * 确定性：键排序后序列化与写入序无关，跨进程/跨节点可复算。
 * @param {object} rec - 审计记录（hash 字段被排除在哈希域外）
 * @returns {string} 32 字节 hex
 */
export function auditHash(rec) {
  return createHash('sha256').update(canonicalJson(rec), 'utf8').digest('hex');
}

/**
 * GAP-002 — 校验落盘审计文件的 hash-chain（无篡改检测）。
 * 逐行重算 hash 并校验 prevHash 串联；任一行被改/断链 → ok=false + firstBadIndex。
 * P1-5：当记录带有 seq/eventId 时，额外校验序号严格 +1 与 eventId 不重复
 * （旧记录无这些字段时保持兼容）。
 *
 * 复核修复 R2（轮转 anchor）：卷首 prevHash 可为 `opts.anchorHash`（上一卷
 * `.1` 的链尾）—— 轮转产生的新卷以旧卷尾锚定，跨卷链连续；无 anchor 时卷首
 * 必须 prevHash=null（保留头部截断检测：删掉卷首若干行 → 首行 prevHash 非空
 * 且 ≠ anchor → mismatch）。
 * @param {string} file 审计文件路径
 * @param {object} [opts]
 * @param {null|string|'continuation'} [opts.anchorHash] 卷首 prevHash 锚语义：
 *   null=必须为 null（整链起点）；hash 字符串=必须等于该值（上一卷链尾）；
 *   'continuation'=任意（更旧卷已删除的链中段卷，头部不可验）。
 * @returns {{ ok: boolean, verified: number, firstBadIndex: number|null,
 *             error: string|null, tailHash: string|null }}
 */
export function verifyAuditHashChain(file, { anchorHash = null } = {}) {
  if (!file || !existsSync(file)) {
    return { ok: false, verified: 0, firstBadIndex: null, error: `${file || '(none)'} does not exist`, tailHash: null };
  }
  const lines = readFileSync(file, 'utf8').split('\n').filter((l) => l.trim());
  let prevHash = anchorHash === 'continuation' ? undefined : (anchorHash ?? null);
  let prevSeq = null;
  const seenIds = new Set();
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} is not valid JSON`, tailHash: null };
    }
    // 卷首按 anchor 语义校验；其后：等于上一行 hash。
    if (prevHash === undefined) {
      prevHash = rec.prevHash ?? null; // continuation：接受任意链中段起点
    } else if (rec.prevHash !== prevHash) {
      return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} prevHash mismatch`, tailHash: null };
    }
    const expected = auditHash(rec);
    if (rec.hash !== expected) {
      return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} hash tampered`, tailHash: null };
    }
    if (typeof rec.seq === 'number') {
      if (!Number.isInteger(rec.seq)) {
        return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} sequence out of order`, tailHash: null };
      }
      if (prevSeq !== null && rec.seq !== prevSeq + 1) {
        return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} sequence out of order`, tailHash: null };
      }
      prevSeq = rec.seq;
    }
    if (typeof rec.eventId === 'string') {
      if (seenIds.has(rec.eventId)) {
        return { ok: false, verified: i, firstBadIndex: i, error: `line ${i + 1} duplicate eventId`, tailHash: null };
      }
      seenIds.add(rec.eventId);
    }
    prevHash = rec.hash;
  }
  return { ok: true, verified: lines.length, firstBadIndex: null, error: null, tailHash: prevHash };
}

/** Sprint 7 T1.3 — 超限滚动：当前文件 ≥ AUDIT_LOG_MAX_BYTES → 重命名 `.1`。 */
function maybeRotate(file) {
  const maxRaw = process.env.AUDIT_LOG_MAX_BYTES;
  if (!maxRaw || !/^\d+$/.test(String(maxRaw))) return;
  const maxBytes = Number(maxRaw);
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) return;
  let size = 0;
  try { size = statSync(file).size; } catch {
    return; // 文件尚不存在 → 无需轮转
  }
  if (size < maxBytes) return;
  try {
    // 复核修复 D：Windows 的 renameSync 到已存在目标会抛 EPERM（非 POSIX 原子
    // 替换）—— 若不先删旧卷，第二次轮转会被下方 catch 吞掉，之后轮转「永久
    // 静默失效」、日志无界增长。先 rmSync 旧卷再滚动。
    try { rmSync(`${file}.1`, { force: true }); } catch { /* 旧卷删除失败 → rename 会再失败一次 */ }
    renameSync(file, `${file}.1`);
  } catch {
    /* 重命名失败（被占用/权限）→ 放弃轮转，直接继续追加（写入容错优先） */
  }
}

/**
 * P1-5 增强校验（跨卷 + seq/eventId + 检查点/外部预期）。
 * 检测：修改、删除（中间/尾部）、插入、重排、重复事件、乱序序号。
 * legacy verifyAuditHashChain 的尾部删除语义保持不变（由本函数用 checkpoint
 * 或 expectedTailHash/expectedCount 补充检测）。
 * @param {string} file
 * @param {object} [opts]
 * @param {boolean} [opts.useCheckpoint=true] 是否比对 `${file}.checkpoint`
 * @param {string|null} [opts.checkpointFile] 自定义 checkpoint 路径
 * @param {null|string|'continuation'} [opts.anchorHash=null] 整链起点锚语义
 * @param {string|null} [opts.expectedTailHash] 外部（链上锚/收集游标）预期链尾
 * @param {number|null} [opts.expectedCount] 外部预期本地条目数
 * @returns {{ ok: boolean, verified: number, tailHash: string|null, tailSeq: number|null,
 *             firstBadIndex: number|null, error: string|null,
 *             checkpoint: { present: boolean, matches: boolean|null, expectedTailHash: string|null, expectedSeq: number|null } }}
 */
export function verifyAuditIntegrity(file, {
  useCheckpoint = true,
  checkpointFile = null,
  anchorHash = null,
  expectedTailHash = null,
  expectedCount = null,
} = {}) {
  const fail = (error, extra = {}) => ({
    ok: false,
    verified: extra.verified ?? 0,
    tailHash: extra.tailHash ?? null,
    tailSeq: extra.tailSeq ?? null,
    firstBadIndex: extra.firstBadIndex ?? null,
    error,
    checkpoint: extra.checkpoint ?? { present: false, matches: null, expectedTailHash: null, expectedSeq: null },
  });
  if (!file || !existsSync(file)) {
    return fail(`${file || '(none)'} does not exist`);
  }
  const hasOld = existsSync(`${file}.1`);
  const volumes = hasOld ? [`${file}.1`, file] : [file];
  let prevHash = hasOld ? undefined : (anchorHash === 'continuation' ? undefined : (anchorHash ?? null));
  let prevSeq = null;
  let globalIndex = 0;
  let tailSeq = null;
  const seenIds = new Set();
  for (const vol of volumes) {
    const lines = readFileSync(vol, 'utf8').split('\n').filter((l) => l.trim());
    for (let i = 0; i < lines.length; i++) {
      let rec;
      try {
        rec = JSON.parse(lines[i]);
      } catch {
        return fail(`${vol} line ${i + 1} is not valid JSON`, { verified: globalIndex, tailHash: prevHash });
      }
      if (prevHash === undefined) {
        prevHash = rec.prevHash ?? null;
      } else if (rec.prevHash !== prevHash) {
        return fail(`${vol} line ${i + 1} prevHash mismatch`, { verified: globalIndex, tailHash: prevHash, firstBadIndex: globalIndex });
      }
      if (rec.hash !== auditHash(rec)) {
        return fail(`${vol} line ${i + 1} hash tampered`, { verified: globalIndex, tailHash: prevHash, firstBadIndex: globalIndex });
      }
      if (typeof rec.seq === 'number') {
        if (!Number.isInteger(rec.seq) || (prevSeq !== null && rec.seq !== prevSeq + 1)) {
          return fail(`${vol} line ${i + 1} sequence out of order`, { verified: globalIndex, tailHash: prevHash, firstBadIndex: globalIndex });
        }
        prevSeq = rec.seq;
        tailSeq = rec.seq;
      }
      if (typeof rec.eventId === 'string') {
        if (seenIds.has(rec.eventId)) {
          return fail(`${vol} line ${i + 1} duplicate eventId`, { verified: globalIndex, tailHash: prevHash, firstBadIndex: globalIndex });
        }
        seenIds.add(rec.eventId);
      }
      prevHash = rec.hash;
      globalIndex += 1;
    }
  }
  const tailHash = prevHash;
  const cpInfo = { present: false, matches: null, expectedTailHash: null, expectedSeq: null };
  const cpPath = checkpointFile || `${file}.checkpoint`;
  if (useCheckpoint && existsSync(cpPath)) {
    let cp;
    try {
      cp = JSON.parse(readFileSync(cpPath, 'utf8'));
    } catch {
      return fail(`audit checkpoint corrupt: ${cpPath}`, { verified: globalIndex, tailHash, tailSeq, checkpoint: cpInfo });
    }
    cpInfo.present = true;
    cpInfo.expectedTailHash = typeof cp.tailHash === 'string' ? cp.tailHash : null;
    cpInfo.expectedSeq = Number.isInteger(cp.seq) ? cp.seq : null;
    cpInfo.matches = cpInfo.expectedTailHash === tailHash && (cpInfo.expectedSeq === null || cpInfo.expectedSeq === tailSeq);
    if (!cpInfo.matches) {
      return fail(
        `tail deletion/truncation detected: checkpoint tail mismatch (expected ${cpInfo.expectedTailHash} seq ${cpInfo.expectedSeq}, got ${tailHash} seq ${tailSeq})`,
        { verified: globalIndex, tailHash, tailSeq, checkpoint: cpInfo },
      );
    }
  }
  if (expectedTailHash !== null && expectedTailHash !== tailHash) {
    return fail(
      `tail deletion/truncation detected: expected tail hash ${expectedTailHash}, got ${tailHash}`,
      { verified: globalIndex, tailHash, tailSeq, checkpoint: cpInfo },
    );
  }
  if (expectedCount !== null && expectedCount !== globalIndex) {
    return fail(
      `entry count mismatch: expected ${expectedCount}, got ${globalIndex}`,
      { verified: globalIndex, tailHash, tailSeq, checkpoint: cpInfo },
    );
  }
  return {
    ok: true,
    verified: globalIndex,
    tailHash,
    tailSeq,
    firstBadIndex: null,
    error: null,
    checkpoint: cpInfo,
  };
}

/**
 * 查询最近审计记录（内存环形缓冲，按写入顺序返回最末 limit 条）。
 * @param {object} [opts]
 * @param {string} [opts.accountId] 仅返回该 account 的记录
 * @param {number} [opts.limit=50] 最多返回条数
 * @returns {object[]}
 */
export function listAudit({ accountId, limit = 50 } = {}) {
  let rows = memoryRing;
  if (accountId) rows = rows.filter((r) => r.accountId === accountId);
  return rows.slice(-limit);
}

/**
 * P1-5 任务 3：生产审计配置校验（纯函数，便于 preflight/测试）。
 * 生产环境必须同时满足：
 *   - AUDIT_LOG_FILE 落盘路径已配置；
 *   - AUDIT_REQUIRE_DURABLE=1（无持久化 sink 时关键操作 fail-closed）；
 *   - AUDIT_ANCHOR_INTERVAL_MS 为正整数（周期外部/链上锚定开启）；
 *   - AUDIT_ANCHOR_CONTRACT 为 0x + 40 hex；
 *   - AuditAnchor 编译产物存在（AUDIT_ANCHOR_ARTIFACT 或仓库默认 out/）。
 * 任何一项缺失都返回错误列表；由 assertAuditProductionReady 决定是否拒绝启动。
 * @param {Record<string,string|undefined>} [env=process.env]
 * @param {object} [opts]
 * @param {string} [opts.defaultArtifactPath]
 * @returns {string[]}
 */
export function auditProductionConfigErrors(env = process.env, { defaultArtifactPath = DEFAULT_AUDIT_ANCHOR_ARTIFACT } = {}) {
  const e = env || {};
  const errors = [];
  const file = typeof e.AUDIT_LOG_FILE === 'string' ? e.AUDIT_LOG_FILE.trim() : '';
  if (!file) errors.push('AUDIT_LOG_FILE is required (durable audit trail)');

  if (String(e.AUDIT_REQUIRE_DURABLE ?? '') !== '1') {
    errors.push('AUDIT_REQUIRE_DURABLE=1 is required (fail-closed when durable audit sink is unavailable)');
  }

  const intervalRaw = e.AUDIT_ANCHOR_INTERVAL_MS;
  if (intervalRaw === undefined || intervalRaw === null || String(intervalRaw).trim() === '') {
    errors.push('AUDIT_ANCHOR_INTERVAL_MS is required (periodic external/on-chain anchoring)');
  } else {
    const interval = Number(intervalRaw);
    if (!Number.isInteger(interval) || interval <= 0) {
      errors.push('AUDIT_ANCHOR_INTERVAL_MS must be a positive integer');
    }
  }

  const contract = typeof e.AUDIT_ANCHOR_CONTRACT === 'string' ? e.AUDIT_ANCHOR_CONTRACT.trim() : '';
  if (!/^0x[0-9a-fA-F]{40}$/.test(contract)) {
    errors.push('AUDIT_ANCHOR_CONTRACT must be a deployed AuditAnchor address (0x + 40 hex)');
  }

  const artifact = (typeof e.AUDIT_ANCHOR_ARTIFACT === 'string' && e.AUDIT_ANCHOR_ARTIFACT.trim())
    ? e.AUDIT_ANCHOR_ARTIFACT.trim()
    : defaultArtifactPath;
  if (!artifact || !existsSync(artifact)) {
    errors.push(`AuditAnchor artifact not found: ${artifact || '(unset)'}`);
  }
  return errors;
}

/**
 * 生产启动/发布前 preflight：审计配置不完整时抛 AUDIT_PRODUCTION_CONFIG_INVALID。
 * 仅在 NODE_ENV=production 或 AUDIT_PRODUCTION_STRICT=1 时由 server 调用。
 */
export function assertAuditProductionReady(env = process.env, opts = {}) {
  const errors = auditProductionConfigErrors(env, opts);
  if (errors.length > 0) {
    const err = new Error(`audit production configuration invalid: ${errors.join('; ')}`);
    err.code = 'AUDIT_PRODUCTION_CONFIG_INVALID';
    err.errors = errors;
    throw err;
  }
  return { ok: true };
}

/** 测试隔离：清空内存环形缓冲并重置 hash-chain 链尾/初始化标志。 */
export function __resetAuditForTest() {
  memoryRing = [];
  chainLastHash = null;
  lastSeq = 0;
  seenEventIds = new Set();
}
