/**
 * P0-3 攻击测试：日累计预算/预占账本。
 *
 * 覆盖验收标准：
 *   - 两个实例共享账本时并发请求不能突破日额度；
 *   - 每笔预占有唯一 reservation_id，结算确认前不计入已消费、失败/超时释放；
 *   - 同一 requestId 重复提交不能重复占用或重复放行；
 *   - 服务重启（文件账本重新加载）后预算状态仍然正确；
 *   - 超时交易不会无限期占用预算；
 *   - 跨日边界与时区（UTC）规则明确。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as x402 from '../src/index.js';

const SECRET = 'budget-attack-secret';
const hmacSign = async (preimage) => crypto.createHmac('sha256', SECRET).update(preimage).digest('hex');

const policy = {
  type: 'limit',
  maxPerTx: '1000',
  maxDaily: '100',
  tierThresholds: { smallThreshold: '100000', largeThreshold: '200000' }
};

function pay(amount, requestId) {
  return {
    amount,
    payTo: '0x1111111111111111111111111111111111111111',
    asset: 'USDC',
    chain: 'base',
    purpose: 'api-credits',
    requestId,
    idempotencyKey: requestId
  };
}

function makeGuardrail(overrides = {}) {
  return x402.createX402Guardrail({
    agentId: 'agent-budget',
    policy,
    sign: hmacSign,
    ...overrides
  });
}

test('[P0-3] shared ledger: two guardrail instances cannot collectively exceed maxDaily', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const g1 = makeGuardrail({ spendLedger: ledger });
  const g2 = makeGuardrail({ spendLedger: ledger });

  const [r1, r2] = await Promise.all([
    g1.evaluatePayment(pay('60', 'req-a')),
    g2.evaluatePayment(pay('60', 'req-b'))
  ]);
  const allowed = [r1, r2].filter((r) => r.decision === x402.DECISIONS.ALLOW);
  assert.equal(allowed.length, 1, 'only one of the two 60-unit payments fits a 100/day cap');
  assert.equal(String(await ledger.pending('agent-budget')), '60');
});

test('[P0-3] reservation_id is unique; hold is pending, not spent, until settle', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });

  const first = await guardrail.evaluatePayment(pay('30', 'req-1'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW, first.reason);
  assert.match(first.reservationId, /^rsv_/);
  assert.equal(await ledger.pending('agent-budget'), '30');
  assert.equal(await ledger.spent('agent-budget'), '0');

  const record = await guardrail.getReservation(first.reservationId);
  assert.equal(record.state, x402.RESERVATION_STATES.RESERVED);

  const pending = await guardrail.markPending(first.reservationId);
  assert.equal(pending.ok, true);
  assert.equal((await guardrail.getReservation(first.reservationId)).state, x402.RESERVATION_STATES.PENDING);

  const settled = await guardrail.settle(first.reservationId);
  assert.equal(settled.ok, true);
  assert.equal((await guardrail.getReservation(first.reservationId)).state, x402.RESERVATION_STATES.SETTLED);
  assert.equal(await ledger.pending('agent-budget'), '0');
  assert.equal(await ledger.spent('agent-budget'), '30');

  const second = await guardrail.evaluatePayment(pay('30', 'req-2'));
  assert.equal(second.decision, x402.DECISIONS.ALLOW);
  assert.notEqual(second.reservationId, first.reservationId, 'each reservation gets its own id');
});

test('[P0-3] duplicate requestId is rejected: no double hold and no double allow', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });

  const first = await guardrail.evaluatePayment(pay('60', 'req-dup'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW, first.reason);

  const second = await guardrail.evaluatePayment(pay('60', 'req-dup'));
  assert.equal(second.decision, x402.DECISIONS.DENY);
  assert.match(second.reason, /duplicate/i);
  assert.equal(second.reservationId, first.reservationId);
  assert.equal(await ledger.pending('agent-budget'), '60', 'retry must not reserve a second hold');

  // A different request cannot fit either because the original hold still stands.
  const other = await guardrail.evaluatePayment(pay('60', 'req-other'));
  assert.equal(other.decision, x402.DECISIONS.DENY);
});

test('[P0-3] concurrent duplicate requestId yields exactly one authorization', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });

  const results = await Promise.all([
    guardrail.evaluatePayment(pay('60', 'req-race')),
    guardrail.evaluatePayment(pay('60', 'req-race'))
  ]);
  const allowed = results.filter((r) => r.decision === x402.DECISIONS.ALLOW);
  assert.equal(allowed.length, 1, 'duplicate retry must not double authorize');
  assert.equal(await ledger.pending('agent-budget'), '60');
});

test('[P0-3] same requestId with a different amount is rejected as duplicate conflict', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });
  const first = await guardrail.evaluatePayment(pay('10', 'req-conflict'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW);
  const changed = await guardrail.evaluatePayment(pay('20', 'req-conflict'));
  assert.equal(changed.decision, x402.DECISIONS.DENY);
  assert.match(changed.reason, /duplicate/i);
  assert.equal(await ledger.pending('agent-budget'), '10');
});

test('[P0-3] failed reservation releases the hold and allows a retry with the same requestId', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });

  const first = await guardrail.evaluatePayment(pay('60', 'req-retry'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW);
  const failed = await guardrail.fail(first.reservationId, { reason: 'settlement failed' });
  assert.equal(failed.ok, true);
  assert.equal((await guardrail.getReservation(first.reservationId)).state, x402.RESERVATION_STATES.FAILED);
  assert.equal(await ledger.pending('agent-budget'), '0');
  assert.equal(await ledger.spent('agent-budget'), '0');

  const retry = await guardrail.evaluatePayment(pay('60', 'req-retry'));
  assert.equal(retry.decision, x402.DECISIONS.ALLOW, 'retry after failure should be allowed');
  assert.notEqual(retry.reservationId, first.reservationId);
});

test('[P0-3] failed evidence signing marks reservation FAILED and releases budget', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  let calls = 0;
  const guardrail = makeGuardrail({
    spendLedger: ledger,
    sign: async () => {
      calls += 1;
      throw new Error('signer offline');
    }
  });
  await assert.rejects(() => guardrail.evaluatePayment(pay('40', 'req-sign-fail')), /signer offline/);
  assert.equal(calls, 1);
  assert.equal(await ledger.pending('agent-budget'), '0');
  const records = await ledger.list('agent-budget');
  assert.equal(records.length, 1);
  assert.equal(records[0].state, x402.RESERVATION_STATES.FAILED);
});

test('[P0-3] expired reservations are reclaimed and cannot hold budget forever', async () => {
  let clock = Date.parse('2026-12-30T12:00:00Z');
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 10_000, now: () => clock });
  const guardrail = makeGuardrail({ spendLedger: ledger, snapshotTtlMs: 10_000, now: () => clock });

  const first = await guardrail.evaluatePayment(pay('60', 'req-expire-1'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW);
  const blocked = await guardrail.evaluatePayment(pay('60', 'req-expire-2'));
  assert.equal(blocked.decision, x402.DECISIONS.DENY);

  clock += 10_001; // past the reservation TTL
  const after = await guardrail.evaluatePayment(pay('60', 'req-expire-3'));
  assert.equal(after.decision, x402.DECISIONS.ALLOW, after.reason);
  assert.equal((await guardrail.getReservation(first.reservationId)).state, x402.RESERVATION_STATES.EXPIRED);
});

test('[P0-3] file ledger survives a restart: settled spend still counts against the cap', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-ledger-'));
  const file = path.join(dir, 'spend.json');
  try {
    const ledger1 = x402.createFileSpendLedger(file, { ttlMs: 60_000 });
    const g1 = makeGuardrail({ spendLedger: ledger1 });
    const first = await g1.evaluatePayment(pay('60', 'req-persist-1'));
    assert.equal(first.decision, x402.DECISIONS.ALLOW, first.reason);
    const settled = await g1.settle(first.reservationId);
    assert.equal(settled.ok, true);
    assert.equal(await ledger1.spent('agent-budget'), '60');

    // Simulate a process restart: brand-new ledger instance loaded from the same file.
    const ledger2 = x402.createFileSpendLedger(file, { ttlMs: 60_000 });
    assert.equal(await ledger2.spent('agent-budget'), '60');
    const g2 = makeGuardrail({ spendLedger: ledger2 });
    const over = await g2.evaluatePayment(pay('60', 'req-persist-2'));
    assert.equal(over.decision, x402.DECISIONS.DENY, 'settled spend must survive restart');
    const fits = await g2.evaluatePayment(pay('40', 'req-persist-3'));
    assert.equal(fits.decision, x402.DECISIONS.ALLOW, fits.reason);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[P0-3] cross-day rule: daily cap resets at 00:00 UTC, not local midnight', async () => {
  let clock = Date.parse('2026-12-30T23:59:30Z');
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000, now: () => clock });
  const guardrail = makeGuardrail({ spendLedger: ledger, snapshotTtlMs: 60_000, now: () => clock });

  const first = await guardrail.evaluatePayment(pay('60', 'req-day-1'));
  assert.equal(first.decision, x402.DECISIONS.ALLOW);
  assert.equal((await guardrail.settle(first.reservationId)).ok, true);
  const sameDay = await guardrail.evaluatePayment(pay('60', 'req-day-2'));
  assert.equal(sameDay.decision, x402.DECISIONS.DENY);

  clock = Date.parse('2026-12-31T00:00:10Z');
  const nextDay = await guardrail.evaluatePayment(pay('60', 'req-day-3'));
  assert.equal(nextDay.decision, x402.DECISIONS.ALLOW, nextDay.reason);
});

test('[P0-3] withGuardrail settles on success and fails reservation on payment error', async () => {
  const ledger = x402.createInMemorySpendLedger({ ttlMs: 60_000 });
  const guardrail = makeGuardrail({ spendLedger: ledger });

  const okPay = x402.withGuardrail(guardrail, async () => ({ status: 200 }));
  const ok = await okPay(pay('30', 'req-wg-ok'));
  assert.equal(ok.allowed, true, ok.reason);
  const okRecord = await guardrail.getReservation(ok.evaluation.reservationId);
  assert.equal(okRecord.state, x402.RESERVATION_STATES.SETTLED);
  assert.equal(await ledger.spent('agent-budget'), '30');

  const failingGuardrail = makeGuardrail({ spendLedger: ledger });
  const badPay = x402.withGuardrail(failingGuardrail, async () => {
    throw new Error('network failed');
  });
  await assert.rejects(() => badPay(pay('20', 'req-wg-fail')), /network failed/);
  const records = await ledger.list('agent-budget');
  const failedRecord = records.find((r) => r.requestId === 'req-wg-fail');
  assert.equal(failedRecord.state, x402.RESERVATION_STATES.FAILED);
  assert.equal(await ledger.pending('agent-budget'), '0');
  assert.equal(await ledger.spent('agent-budget'), '30', 'failed payment must not become spent');
});
