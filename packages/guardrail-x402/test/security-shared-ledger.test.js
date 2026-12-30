/**
 * P0-3 任务 2：多实例共享预算账本（SQLite）测试。
 *
 * 覆盖：
 *   - 基本状态机/幂等/结算/失败/TTL 过期在 SQLite 账本上与参考实现一致；
 *   - 两个独立进程并发 reserve 不能突破共享日额度（无超卖/双花）；
 *   - 跨进程共享 idempotencyKey 只产生一条预占；
 *   - 跨进程状态流转（markPending/settle）对另一实例即时可见；
 *   - guardrail 注入共享 SQLite 账本后并发评估不超 maxDaily。
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as x402 from '../src/index.js';

const SRC_URL = pathToFileURL(fileURLToPath(new URL('../src/index.js', import.meta.url))).href;

let dir;
const ledgers = [];

function freshFile(name = 'spend.sqlite') {
  dir = mkdtempSync(join(tmpdir(), 'p03-shared-ledger-'));
  return join(dir, name);
}

function openLedger(file, opts = {}) {
  const l = x402.createSqliteSpendLedger(file, opts);
  ledgers.push(l);
  return l;
}

function writeWorkerScript() {
  const script = join(dir, 'worker.mjs');
  writeFileSync(script, `
import { createSqliteSpendLedger } from ${JSON.stringify(SRC_URL)};
const op = process.env.OP || 'reserve';
const now = process.env.NOW ? Number(process.env.NOW) : Date.now;
const ledger = createSqliteSpendLedger(process.env.LEDGER_FILE, { ttlMs: 60000, now });
if (op === 'reserve') {
  const count = Number(process.env.COUNT);
  const tag = process.env.TAG;
  const fixed = process.env.FIXED_KEY || null;
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push(await ledger.reserve(process.env.AGENT, process.env.AMOUNT, {
      maxDaily: process.env.MAX,
      idempotencyKey: fixed || (tag + '-' + i),
    }));
  }
  ledger.close();
  process.stdout.write(JSON.stringify(out));
} else if (op === 'advance') {
  const id = process.env.RESERVATION_ID;
  const pending = await ledger.markPending(id);
  const settled = await ledger.settle(id, { amount: process.env.SETTLE_AMOUNT });
  const record = await ledger.get(id);
  const spent = await ledger.spent(process.env.AGENT);
  const active = await ledger.pending(process.env.AGENT);
  ledger.close();
  process.stdout.write(JSON.stringify({ pending, settled, record, spent, active }));
} else {
  ledger.close();
  throw new Error('unknown OP ' + op);
}
`, 'utf8');
  return script;
}

function runWorker(script, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(`worker exited ${code}: ${stderr.slice(-1500)}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout));
      } catch (err) {
        reject(new Error(`worker invalid JSON: ${stdout.slice(0, 500)} / ${err.message}`));
      }
    });
  });
}

afterEach(() => {
  for (const l of ledgers.splice(0)) {
    try { l.close(); } catch { /* already closed */ }
  }
  try { if (dir) rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  dir = null;
});

test('[P0-3/任务2] SQLite 账本：状态机、幂等、结算/失败、TTL 过期与参考实现一致', async () => {
  const file = freshFile();
  let t = 1_700_000_000_000;
  const ledger = openLedger(file, { ttlMs: 1_000, now: () => t });

  const r1 = await ledger.reserve('agent-1', '60', {
    maxDaily: '100', idempotencyKey: 'k1', requestId: 'req-1',
  });
  assert.equal(r1.reserved, true);
  assert.match(r1.reservationId, /^rsv_/);
  assert.equal(await ledger.pending('agent-1'), '60');

  // 幂等重复：同 key 返回原 reservationId，不再占用
  const dup = await ledger.reserve('agent-1', '60', { maxDaily: '100', idempotencyKey: 'k1' });
  assert.equal(dup.reserved, false);
  assert.equal(dup.duplicate, true);
  assert.equal(dup.reservationId, r1.reservationId);
  assert.equal(await ledger.pending('agent-1'), '60');

  // 第二个 60 超日额度（60 + 60 > 100）
  const denied = await ledger.reserve('agent-1', '60', { maxDaily: '100', idempotencyKey: 'k2' });
  assert.equal(denied.reserved, false);
  assert.match(denied.reason, /daily cap/);

  // 另一实例（共享文件）可见同一预占并推进状态
  const ledger2 = openLedger(file, { ttlMs: 1_000, now: () => t });
  assert.equal((await ledger2.lookup('agent-1', 'k1')).id, r1.reservationId);
  assert.deepEqual(await ledger2.markPending(r1.reservationId), { ok: true, state: 'PENDING' });
  const settled = await ledger2.settle(r1.reservationId, { amount: '50' });
  assert.deepEqual(settled, { ok: true, state: 'SETTLED', amount: '50' });
  assert.equal(await ledger.pending('agent-1'), '0');
  assert.equal(await ledger.spent('agent-1'), '50');

  // 失败释放：再预占 40，fail 后不占额度
  t += 10;
  const r3 = await ledger.reserve('agent-1', '40', { maxDaily: '100', idempotencyKey: 'k3' });
  assert.equal(r3.reserved, true);
  assert.equal(await ledger.pending('agent-1'), '40');
  assert.equal((await ledger.fail(r3.reservationId, { reason: 'sim-failed' })).ok, true);
  assert.equal(await ledger.pending('agent-1'), '0');

  // TTL 过期：t+2000 超过 ttl，新实例读取时自动 EXPIRED 并释放额度
  const r4 = await ledger.reserve('agent-1', '30', { maxDaily: '100', idempotencyKey: 'k4', ttlMs: 1_000 });
  assert.equal(r4.reserved, true);
  t += 2_000;
  assert.equal(await ledger.pending('agent-1'), '0');
  assert.equal((await ledger.get(r4.reservationId)).state, 'EXPIRED');

  // 事件历史完整可审计
  const rec = await ledger.get(r1.reservationId);
  assert.deepEqual(rec.history.map((h) => h.state), ['CREATED', 'RESERVED', 'PENDING', 'SETTLED']);
  assert.equal((await ledger.list('agent-1')).length, 3); // r1(settled) + r3(failed) + r4(expired)；r2 被拒未落库
});

test('[P0-3/任务2] 两个独立进程并发 reserve 不能突破共享日额度', async () => {
  const file = freshFile();
  const script = writeWorkerScript();
  const base = { LEDGER_FILE: file, AGENT: 'agent-shared', AMOUNT: '300', MAX: '1000', COUNT: '5', OP: 'reserve' };
  const [a, b] = await Promise.all([
    runWorker(script, { ...base, TAG: 'p1' }),
    runWorker(script, { ...base, TAG: 'p2' }),
  ]);
  const results = [...a, ...b];
  const reserved = results.filter((r) => r.reserved === true);
  const denied = results.filter((r) => r.reserved === false && !r.duplicate);
  assert.equal(reserved.length, 3, `expected 3 reservations (900<=1000), got ${reserved.length}`);
  assert.equal(denied.length, 7);
  assert.equal(new Set(reserved.map((r) => r.reservationId)).size, 3);

  const ledger = openLedger(file);
  assert.equal(await ledger.pending('agent-shared'), '900');
  assert.equal((await ledger.list('agent-shared')).length, 3);
});

test('[P0-3/任务2] 跨进程共享 idempotencyKey 只产生一条预占', async () => {
  const file = freshFile();
  const script = writeWorkerScript();
  const base = {
    LEDGER_FILE: file, AGENT: 'agent-idem', AMOUNT: '250', MAX: '1000', COUNT: '1',
    OP: 'reserve', FIXED_KEY: 'shared-idempotency-key',
  };
  const [a, b] = await Promise.all([
    runWorker(script, { ...base, TAG: 'w1' }),
    runWorker(script, { ...base, TAG: 'w2' }),
  ]);
  const results = [a[0], b[0]];
  const reserved = results.filter((r) => r.reserved === true);
  const dups = results.filter((r) => r.duplicate === true);
  assert.equal(reserved.length, 1);
  assert.equal(dups.length, 1);
  assert.equal(dups[0].reservationId, reserved[0].reservationId);

  const ledger = openLedger(file);
  assert.equal(await ledger.pending('agent-idem'), '250');
  assert.equal((await ledger.list('agent-idem')).length, 1);
});

test('[P0-3/任务2] 跨进程状态流转（markPending/settle）对另一实例即时可见', async () => {
  const file = freshFile();
  const t0 = 1_700_000_000_000;
  let current = t0;
  const ledger = openLedger(file, { ttlMs: 60_000, now: () => current });
  const r = await ledger.reserve('agent-x', '100', { maxDaily: '1000', idempotencyKey: 'cross-1' });
  assert.equal(r.reserved, true);

  const script = writeWorkerScript();
  const child = await runWorker(script, {
    OP: 'advance', LEDGER_FILE: file, NOW: String(t0 + 100),
    RESERVATION_ID: r.reservationId, AGENT: 'agent-x', SETTLE_AMOUNT: '80',
  });
  assert.deepEqual(child.pending, { ok: true, state: 'PENDING' });
  assert.deepEqual(child.settled, { ok: true, state: 'SETTLED', amount: '80' });
  assert.equal(child.record.state, 'SETTLED');
  assert.equal(child.record.settledAmount, '80');
  assert.equal(child.spent, '80');
  assert.equal(child.active, '0');

  current = t0 + 200;
  assert.equal(await ledger.spent('agent-x'), '80');
  assert.equal(await ledger.pending('agent-x'), '0');
  assert.equal((await ledger.get(r.reservationId)).state, 'SETTLED');
});

test('[P0-3/任务2] guardrail 注入共享 SQLite 账本：并发评估不超 maxDaily', async () => {
  const file = freshFile();
  const l1 = openLedger(file);
  const l2 = openLedger(file);
  const secret = 'shared-ledger-secret';
  const sign = async (preimage) => (await import('node:crypto'))
    .createHmac('sha256', secret).update(preimage).digest('hex');
  const policy = { type: 'limit', maxPerTx: '1000', maxDaily: '100', tierThresholds: { smallThreshold: '100000', largeThreshold: '200000' } };
  const pay = (requestId) => ({
    amount: '60',
    payTo: '0x1111111111111111111111111111111111111111',
    asset: 'USDC',
    chain: 'base',
    purpose: 'api-credits',
    requestId,
    idempotencyKey: requestId,
  });
  const g1 = x402.createX402Guardrail({ agentId: 'agent-g', policy, sign, spendLedger: l1 });
  const g2 = x402.createX402Guardrail({ agentId: 'agent-g', policy, sign, spendLedger: l2 });
  const [r1, r2] = await Promise.all([
    g1.evaluatePayment(pay('req-a')),
    g2.evaluatePayment(pay('req-b')),
  ]);
  const allowed = [r1, r2].filter((r) => r.decision === x402.DECISIONS.ALLOW);
  assert.equal(allowed.length, 1, 'only one 60-unit payment fits shared maxDaily=100');
  assert.equal(await l1.pending('agent-g'), '60');
});
