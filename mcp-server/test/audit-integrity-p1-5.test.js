/**
 * audit-integrity-p1-5.test.js — 第四轮 P1-5 审计日志完整性 攻击/验收测试
 *
 * 覆盖任务书要求：
 *   - 事件含唯一 ID、时间、Agent ID、授权 ID、交易 ID 与单调序号，前序 hash 成链
 *   - 重复事件/乱序/修改/删除（中间+尾部）/插入/重排 均可检测
 *   - 审计写失败必须显式抛出（不得静默忽略），关键操作有可调用预检
 *   - 多实例（多进程）写同一审计文件串行化、链一致
 *   - 外部锚定检测尾部截断（strictTail）、灾难恢复（备份→损坏→恢复）
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, copyFileSync, existsSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  recordAudit,
  verifyAuditHashChain,
  verifyAuditIntegrity,
  auditHash,
  validateAuditEvent,
  assertAuditWritable,
  isCriticalAuditEvent,
  listAudit,
  AUDIT_FAILURE_POLICY,
  AuditError,
  __resetAuditForTest,
} from '../src/audit-log.js';
import { auditFileStatus } from '../src/audit-collector.js';
import { replayAuditTrail, verifyAuditAgainstAnchors } from '../src/audit-anchor.js';

const AUDIT_LOG_SRC = fileURLToPath(new URL('../src/audit-log.js', import.meta.url));

let dir;
let file;

function freshFile() {
  dir = mkdtempSync(join(tmpdir(), 'p15-audit-'));
  file = join(dir, 'audit.jsonl');
  process.env.AUDIT_LOG_FILE = file;
  __resetAuditForTest();
  return file;
}

function readRecs(f) {
  return readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

function writeRecs(f, recs) {
  writeFileSync(f, recs.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
}

function rehashChain(recs) {
  let prev = null;
  for (const rec of recs) {
    rec.prevHash = prev;
    rec.hash = auditHash(rec);
    prev = rec.hash;
  }
  return recs;
}

const ENTRY = (i, extra = {}) => ({
  tool: 'smart_account_execute',
  accountId: `acc-${i}`,
  sessionId: `sess-${i}`,
  payloadDigest: `0xdig-${i}`,
  txHash: `0x${i.toString(16).padStart(64, '0')}`,
  errorName: null,
  eventType: 'transaction.execute',
  agentId: `agent-${i}`,
  authorizationId: `auth-${i}`,
  txId: `0xtx-${i}`,
  ...extra,
});

afterEach(() => {
  delete process.env.AUDIT_LOG_FILE;
  delete process.env.AUDIT_LOG_MAX_BYTES;
  delete process.env.AUDIT_REQUIRE_DURABLE;
  delete process.env.NEXUS_INSTANCE_ID;
  __resetAuditForTest();
  try { if (dir) rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  dir = null;
  file = null;
});

function runWriter({ tag, count, eventIdPrefix = `${tag}-evt`, shareEventId = null }) {
  return new Promise((resolve, reject) => {
    const script = join(dir, `writer-${tag}-${Math.random().toString(16).slice(2)}.mjs`);
    const href = pathToFileURL(AUDIT_LOG_SRC).href;
    writeFileSync(script, `
import { recordAudit } from ${JSON.stringify(href)};
const tag = process.env.TEST_TAG;
const count = Number(process.env.TEST_COUNT);
const shared = process.env.TEST_SHARED_EVENT_ID || null;
for (let i = 0; i < count; i++) {
  recordAudit({
    tool: 'smart_account_execute', eventType: 'transaction.execute',
    accountId: 'acc-' + tag, sessionId: 'session-' + tag,
    payloadDigest: '0x' + tag + i, txHash: null, errorName: null,
    agentId: 'agent-' + tag, authorizationId: 'session-' + tag, txId: '0xtx-' + tag + '-' + i,
    eventId: shared && i === 0 ? shared : (process.env.TEST_EVENT_PREFIX || (tag + '-evt')) + '-' + i,
  });
}
`, 'utf8');
    const child = spawn(process.execPath, [script], {
      env: {
        ...process.env,
        AUDIT_LOG_FILE: file,
        TEST_TAG: tag,
        TEST_COUNT: String(count),
        TEST_EVENT_PREFIX: eventIdPrefix,
        TEST_SHARED_EVENT_ID: shareEventId || '',
        NEXUS_INSTANCE_ID: `instance-${tag}`,
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve(stderr);
      else reject(new Error(`writer ${tag} exited ${code}: ${stderr.slice(-2000)}`));
    });
  });
}

// ── 1. 字段完整性 + 链 ────────────────────────────────────────────────────
test('P1-5 事件包含 eventId/timestamp/agentId/authorizationId/txId/seq，并按 prevHash 成链', () => {
  const f = freshFile();
  const r1 = recordAudit(ENTRY(1));
  const r2 = recordAudit(ENTRY(2));

  assert.equal(typeof r1.eventId, 'string');
  assert.ok(r1.eventId.length >= 16);
  assert.notEqual(r1.eventId, r2.eventId);
  assert.ok(!Number.isNaN(Date.parse(r1.timestamp)), 'timestamp must be ISO time');
  assert.equal(r1.agentId, 'agent-1');
  assert.equal(r1.authorizationId, 'auth-1');
  assert.equal(r1.txId, '0xtx-1');
  assert.equal(r1.eventType, 'transaction.execute');
  assert.equal(r1.seq, 1);
  assert.equal(r2.seq, 2);
  assert.equal(r1.prevHash, null);
  assert.equal(r2.prevHash, r1.hash);
  assert.equal(validateAuditEvent(r1).ok, true);
  assert.equal(validateAuditEvent(r2).ok, true);
  assert.equal(verifyAuditIntegrity(f).ok, true);

  // 缺省身份字段补 null（仍为合法事件字段）。
  const r3 = recordAudit({ tool: 'smart_account_preview', sessionId: 's', accountId: 'a' });
  assert.equal(r3.agentId, null);
  assert.equal(r3.authorizationId, null);
  assert.equal(r3.txId, null);
  assert.equal(r3.seq, 3);
});

// ── 2. 重复事件 ───────────────────────────────────────────────────────────
test('P1-5 重复 eventId 被拒绝且不追加/不推进链（含进程重启后磁盘查重）', () => {
  const f = freshFile();
  const r1 = recordAudit(ENTRY(1, { eventId: 'evt-fixed-1' }));
  assert.throws(
    () => recordAudit(ENTRY(2, { eventId: 'evt-fixed-1' })),
    (err) => err instanceof AuditError && err.code === 'AUDIT_DUPLICATE_EVENT',
  );
  assert.equal(readRecs(f).length, 1);

  // 重启（内存链/去重集合清空）后，磁盘扫描仍拒绝重复事件。
  __resetAuditForTest();
  assert.throws(
    () => recordAudit(ENTRY(3, { eventId: 'evt-fixed-1' })),
    (err) => err instanceof AuditError && err.code === 'AUDIT_DUPLICATE_EVENT',
  );
  const r2 = recordAudit(ENTRY(2));
  assert.equal(r2.seq, 2);
  assert.equal(r2.prevHash, r1.hash);
  assert.equal(verifyAuditIntegrity(f).ok, true);
  assert.equal(verifyAuditIntegrity(f).verified, 2);
});

// ── 3. 写失败不得静默忽略 ─────────────────────────────────────────────────
test('P1-5 审计写失败抛出 AuditError、不推进链；assertAuditWritable fail-closed', () => {
  dir = mkdtempSync(join(tmpdir(), 'p15-audit-fail-'));
  const blocker = join(dir, 'blocker');
  writeFileSync(blocker, 'not a directory', 'utf8');
  process.env.AUDIT_LOG_FILE = join(dir, 'blocker', 'audit.jsonl');
  __resetAuditForTest();

  assert.throws(
    () => recordAudit(ENTRY(1)),
    (err) => err instanceof AuditError && err.code === 'AUDIT_WRITE_FAILED',
  );
  assert.equal(listAudit().length, 0, 'failed audit must not enter memory ring');
  assert.throws(
    () => assertAuditWritable(),
    (err) => err instanceof AuditError && err.code === 'AUDIT_WRITE_FAILED',
  );
  assert.equal(isCriticalAuditEvent('smart_account_execute'), true);
  assert.equal(AUDIT_FAILURE_POLICY.onWriteFailure, 'throw');

  // 修复路径后，链从 seq=1/prevHash=null 重新开始（失败事件未占位）。
  const okFile = join(dir, 'ok', 'audit.jsonl');
  process.env.AUDIT_LOG_FILE = okFile;
  __resetAuditForTest();
  const r1 = recordAudit(ENTRY(1));
  assert.equal(r1.seq, 1);
  assert.equal(r1.prevHash, null);
  assert.deepEqual(assertAuditWritable(), { durable: true, file: okFile });

  // 无文件默认降级；AUDIT_REQUIRE_DURABLE=1 → 关键操作预检拒绝。
  delete process.env.AUDIT_LOG_FILE;
  assert.deepEqual(assertAuditWritable(), { durable: false, file: null });
  process.env.AUDIT_REQUIRE_DURABLE = '1';
  assert.throws(
    () => assertAuditWritable(),
    (err) => err instanceof AuditError && err.code === 'AUDIT_FILE_REQUIRED',
  );
});

// ── 4. 篡改/删除/插入/重排检测 ────────────────────────────────────────────
test('P1-5 修改字段被检测（hash tampered）', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const recs = readRecs(f);
  recs[1].payloadDigest = '0xEVIL';
  writeRecs(f, recs);

  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.equal(res.firstBadIndex, 1);
  assert.match(res.error, /hash tampered/);
});

test('P1-5 删除中间行被检测（prevHash mismatch）', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const recs = readRecs(f);
  recs.splice(1, 1);
  writeRecs(f, recs);

  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /prevHash mismatch/);
});

test('P1-5 删除尾部行：legacy verify 语义不变，verifyAuditIntegrity 通过 checkpoint 检测', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const recs = readRecs(f);
  recs.pop();
  writeRecs(f, recs);

  // 既有契约：legacy 逐行校验仍通过（不能破坏 audit-hashchain.test.js）。
  const legacy = verifyAuditHashChain(f);
  assert.equal(legacy.ok, true);
  assert.equal(legacy.verified, 2);

  // P1-5：checkpoint 记录链尾 → 尾部删除被检测。
  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /tail deletion|checkpoint/i);
  assert.equal(res.checkpoint.present, true);
  assert.equal(res.checkpoint.matches, false);
});

test('P1-5 插入自洽伪造行被检测（后续 prevHash mismatch）', () => {
  const f = freshFile();
  const r1 = recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  const recs = readRecs(f);
  const fake = {
    ...r1, eventId: 'evt-fake', payloadDigest: '0xfake', txId: '0xfake',
    seq: 2, prevHash: r1.hash, hash: null,
  };
  fake.hash = auditHash(fake);
  recs.splice(1, 0, fake);
  writeRecs(f, recs);

  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /prevHash mismatch|sequence out of order/);
});

test('P1-5 相邻行重排被检测（prevHash mismatch）', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const recs = readRecs(f);
  const tmp = recs[1];
  recs[1] = recs[2];
  recs[2] = tmp;
  writeRecs(f, recs);

  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /prevHash mismatch/);
});

test('P1-5 重算整链但 seq 乱序 / eventId 重复仍被检测', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));

  // a) 序号乱序（hash 链自洽，但 seq 1,3,2）。
  const recs = readRecs(f);
  recs[1].seq = 3;
  recs[2].seq = 2;
  const rehashed = rehashChain(recs);
  writeRecs(f, rehashed);
  let res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /sequence out of order/);
  assert.equal(verifyAuditHashChain(f).ok, false);

  // b) eventId 重复（hash 链自洽，但两行 eventId 相同）。
  const recs2 = readRecs(f);
  recs2[1].seq = 2; recs2[2].seq = 3; // 恢复 seq 顺序，隔离 eventId 重复这一因素
  recs2[1].eventId = recs2[0].eventId;
  const rehashed2 = rehashChain(recs2);
  writeRecs(f, rehashed2);
  res = verifyAuditIntegrity(f);
  assert.equal(res.ok, false);
  assert.match(res.error, /duplicate eventId/);
});

// ── 5. 多实例统一写入 ─────────────────────────────────────────────────────
test('P1-5 多实例（2 个独立进程并发写同一文件）：链连续、seq 1..N、无重复事件', async () => {
  const f = freshFile();
  await Promise.all([
    runWriter({ tag: 'a', count: 12 }),
    runWriter({ tag: 'b', count: 12 }),
  ]);

  const recs = readRecs(f);
  assert.equal(recs.length, 24);
  const seqs = recs.map((r) => r.seq).sort((x, y) => x - y);
  assert.deepEqual(seqs, Array.from({ length: 24 }, (_, i) => i + 1), 'seq must be contiguous 1..24');
  assert.equal(new Set(recs.map((r) => r.eventId)).size, 24);
  for (let i = 1; i < recs.length; i++) {
    assert.equal(recs[i].prevHash, recs[i - 1].hash, `line ${i + 1} must chain to previous`);
  }
  const instances = new Set(recs.map((r) => r.instanceId));
  assert.deepEqual([...instances].sort(), ['instance-a', 'instance-b']);

  const integrity = verifyAuditIntegrity(f);
  assert.equal(integrity.ok, true);
  assert.equal(integrity.verified, 24);
  assert.equal(integrity.tailSeq, 24);

  // 集中式收集器视角一致。
  const status = auditFileStatus(f);
  assert.equal(status.chainOk, true);
  assert.equal(status.tampered, false);
  assert.equal(status.verified, 24);
});

test('P1-5 多实例并发重复 eventId：恰好一条写入，另一进程被拒绝（不产生重复事件）', async () => {
  const f = freshFile();
  // 单一共享 eventId 在两个进程同时写 → 锁内磁盘查重保证只落一条。
  // 其他事件使用不同前缀，避免干扰。
  await Promise.all([
    runWriter({ tag: 'dup-a', count: 1, shareEventId: 'evt-shared-cross-process' }),
    runWriter({ tag: 'dup-b', count: 1, shareEventId: 'evt-shared-cross-process' }),
  ]).then(
    () => { throw new Error('one writer must have been rejected for duplicate eventId'); },
    () => { /* 预期：其中一个进程因重复 eventId 非零退出 */ },
  );
  const recs = readRecs(f);
  assert.equal(recs.length, 1, 'duplicate event must not be appended twice');
  assert.equal(recs[0].eventId, 'evt-shared-cross-process');
  assert.equal(verifyAuditIntegrity(f).ok, true);
});

// ── 6. 外部锚定 + 灾难恢复 ────────────────────────────────────────────────
test('P1-5 外部锚定：strictTail 检测尾部截断；默认语义保持兼容', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const trail = replayAuditTrail(f);
  const anchors = [{ index: 0, tailHash: trail.tailHash, entryCount: 3 }];

  assert.equal(verifyAuditAgainstAnchors({ trail, anchors }).ok, true);
  assert.equal(verifyAuditAgainstAnchors({ trail, anchors, strictTail: true }).ok, true);

  const recs = readRecs(f);
  recs.pop();
  writeRecs(f, recs);
  const truncated = replayAuditTrail(f);
  assert.equal(truncated.ok, true);
  assert.equal(truncated.count, 2);

  const relaxed = verifyAuditAgainstAnchors({ trail: truncated, anchors });
  assert.equal(relaxed.ok, true, 'legacy rotation semantics remain default');
  assert.equal(relaxed.dropped.length, 1);

  const strict = verifyAuditAgainstAnchors({ trail: truncated, anchors, strictTail: true });
  assert.equal(strict.ok, false);
  assert.match(strict.problems[0].reason, /truncation|exceeds/);
});

test('P1-5 灾难恢复：备份→损坏→校验失败→恢复→校验通过且锚定一致', () => {
  const f = freshFile();
  recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  recordAudit(ENTRY(4));
  const goodTrail = replayAuditTrail(f);
  const anchors = [{ index: 0, tailHash: goodTrail.tailHash, entryCount: goodTrail.count }];

  // 备份（审计卷 + checkpoint）。
  const backup = join(dir, 'backup');
  mkdirSync(backup);
  copyFileSync(f, join(backup, 'audit.jsonl'));
  copyFileSync(`${f}.checkpoint`, join(backup, 'audit.jsonl.checkpoint'));

  // 灾难：删除尾部两行。
  const recs = readRecs(f);
  recs.splice(-2);
  writeRecs(f, recs);
  assert.equal(verifyAuditIntegrity(f).ok, false);
  assert.equal(verifyAuditIntegrity(f).tailSeq, 2);

  // 恢复。
  copyFileSync(join(backup, 'audit.jsonl'), f);
  copyFileSync(join(backup, 'audit.jsonl.checkpoint'), `${f}.checkpoint`);
  const restored = verifyAuditIntegrity(f);
  assert.equal(restored.ok, true);
  assert.equal(restored.verified, 4);
  assert.equal(restored.tailHash, goodTrail.tailHash);

  const restoredTrail = replayAuditTrail(f);
  assert.equal(restoredTrail.ok, true);
  assert.equal(verifyAuditAgainstAnchors({ trail: restoredTrail, anchors, strictTail: true }).ok, true);
});

test('P1-5 轮转（.1 + 当前卷）后完整性校验通过（checkpoint/seq 跨卷一致）', () => {
  const f = freshFile();
  process.env.AUDIT_LOG_MAX_BYTES = '1';
  const r1 = recordAudit(ENTRY(1));
  recordAudit(ENTRY(2));
  recordAudit(ENTRY(3));
  const r4 = recordAudit(ENTRY(4));
  assert.ok(existsSync(`${f}.1`));
  assert.equal(r1.seq, 1);
  assert.equal(r4.seq, 4);

  const res = verifyAuditIntegrity(f);
  assert.equal(res.ok, true);
  assert.equal(res.tailHash, r4.hash);
  assert.equal(res.tailSeq, 4);
  // 当前卷保留最后一条；旧卷 .1 保留前一条（轮转保留策略）。
  assert.equal(res.verified, 2);
  const status = auditFileStatus(f);
  assert.equal(status.chainOk, true);
});
