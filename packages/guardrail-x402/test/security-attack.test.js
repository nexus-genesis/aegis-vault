/**
 * P0-2 攻击测试：x402 授权快照必须与实际结算请求逐字段绑定。
 *
 * 攻击面：
 *   1. verifySettlement() 必须存在并拒绝金额/资产/收款人/链/requestId/agentId/
 *      purpose/nonce 被替换的结算请求，且不消耗合法 nonce（防 DoS）。
 *   2. 过期快照、重复使用同一快照都必须拒绝。
 *   3. withGuardrail() 在授信与执行之间 payment 被篡改时，不得进入支付回调。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as x402 from '../src/index.js';

const { createX402Guardrail, withGuardrail, createInMemoryNonceRegistry, DECISIONS } = x402;

const SECRET = 'x402-attack-secret';
const hmacSign = async (preimage) => crypto.createHmac('sha256', SECRET).update(preimage).digest('hex');
const hmacVerify = async (preimage, signature) =>
  crypto.createHmac('sha256', SECRET).update(preimage).digest('hex') === signature;

const payment = {
  amount: '100',
  payTo: '0x1111111111111111111111111111111111111111',
  asset: 'USDC',
  chain: 'base',
  purpose: 'api-credits',
  requestId: 'req-100'
};

const policy = {
  type: 'limit',
  maxPerTx: '1000',
  maxDaily: '5000',
  tierThresholds: { smallThreshold: '500', largeThreshold: '2000' }
};

function makeGuardrail(overrides = {}) {
  return createX402Guardrail({
    agentId: 'agent-attack',
    policy,
    sign: hmacSign,
    ...overrides
  });
}

async function makeSnapshot(overrides) {
  const guardrail = makeGuardrail(overrides);
  const result = await guardrail.evaluatePayment(payment);
  assert.equal(result.decision, DECISIONS.ALLOW, result.reason);
  return result.snapshot;
}

function settlementFor(snapshot, overrides = {}) {
  return {
    agentId: snapshot.agentId,
    amount: snapshot.amount,
    asset: snapshot.asset,
    payTo: snapshot.payTo,
    chain: snapshot.chain,
    purpose: snapshot.purpose,
    requestId: snapshot.requestId,
    nonce: snapshot.nonce,
    ...overrides
  };
}

test('[P0-2] verifySettlement is exported as the unified settlement verification entry', () => {
  assert.equal(typeof x402.verifySettlement, 'function');
});

test('[P0-2] matching snapshot + settlement verifies and consumes the nonce', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const nonceRegistry = createInMemoryNonceRegistry();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot), {
    verify: hmacVerify,
    nonceRegistry
  });
  assert.equal(res.valid, true, res.reason);
  assert.equal(await nonceRegistry.has(snapshot.nonce), true);
});

test('[P0-2] amount 101 against authorized 100 is rejected and does not burn the nonce', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const nonceRegistry = createInMemoryNonceRegistry();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { amount: '101' }), {
    verify: hmacVerify,
    nonceRegistry
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /amount/i);
  assert.equal(await nonceRegistry.has(snapshot.nonce), false, 'mismatch must not consume the nonce');
});

test('[P0-2] amount 1000 against authorized 100 is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { amount: '1000' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /amount/i);
});

test('[P0-2] settling in a different asset/currency is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { asset: 'USDT' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /asset|currency/i);
});

test('[P0-2] settling to a substituted recipient is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(
    snapshot,
    settlementFor(snapshot, { payTo: '0x2222222222222222222222222222222222222222' }),
    { verify: hmacVerify, nonceRegistry: createInMemoryNonceRegistry() }
  );
  assert.equal(res.valid, false);
  assert.match(res.reason, /payTo|recipient/i);
});

test('[P0-2] settling on a different chain/network is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { chain: 'ethereum' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /chain/i);
});

test('[P0-2] settling under a different order/request id is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { requestId: 'req-999' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /requestId|request/i);
});

test('[P0-2] settling under a different agent identity is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { agentId: 'agent-other' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /agentId|agent/i);
});

test('[P0-2] settling for a different purpose is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { purpose: 'buy-giftcard' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /purpose/i);
});

test('[P0-2] presenting a different authorization nonce is rejected', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const res = await x402.verifySettlement(snapshot, settlementFor(snapshot, { nonce: 'n-other' }), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry()
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /nonce/i);
});

test('[P0-2] an expired snapshot cannot authorize settlement', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const guardrail = makeGuardrail({ snapshotTtlMs: 5_000 });
  const evaluated = await guardrail.evaluatePayment(payment);
  assert.equal(evaluated.decision, DECISIONS.ALLOW);
  const res = await x402.verifySettlement(evaluated.snapshot, settlementFor(evaluated.snapshot), {
    verify: hmacVerify,
    nonceRegistry: createInMemoryNonceRegistry(),
    now: evaluated.snapshot.expiresAt + 1
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /expired/i);
});

test('[P0-2] reusing the same authorization snapshot for a second settlement is denied', async () => {
  assert.equal(typeof x402.verifySettlement, 'function');
  const snapshot = await makeSnapshot();
  const nonceRegistry = createInMemoryNonceRegistry();
  const settlement = settlementFor(snapshot);
  const first = await x402.verifySettlement(snapshot, settlement, { verify: hmacVerify, nonceRegistry });
  assert.equal(first.valid, true, first.reason);
  const replay = await x402.verifySettlement(snapshot, settlement, { verify: hmacVerify, nonceRegistry });
  assert.equal(replay.valid, false);
  assert.match(replay.reason, /already consumed|replay/i);
});

test('[P0-2] withGuardrail refuses to execute when payment amount is mutated after authorization', async () => {
  const mutablePayment = { ...payment };
  let mutated = false;
  const guardrail = makeGuardrail({
    sign: async (preimage) => {
      if (!mutated) {
        mutated = true;
        mutablePayment.amount = '101';
      }
      return hmacSign(preimage);
    }
  });
  let executed = 0;
  const pay = withGuardrail(guardrail, async (p) => {
    executed++;
    return { status: 200, paid: p };
  });
  const result = await pay(mutablePayment);
  assert.equal(result.allowed, false, 'mutated amount must not reach doPayment');
  assert.equal(executed, 0);
});

test('[P0-2] withGuardrail refuses to execute when recipient is mutated after authorization', async () => {
  const mutablePayment = { ...payment };
  let mutated = false;
  const guardrail = makeGuardrail({
    sign: async (preimage) => {
      if (!mutated) {
        mutated = true;
        mutablePayment.payTo = '0x2222222222222222222222222222222222222222';
      }
      return hmacSign(preimage);
    }
  });
  let executed = 0;
  const pay = withGuardrail(guardrail, async (p) => {
    executed++;
    return { status: 200, paid: p };
  });
  const result = await pay(mutablePayment);
  assert.equal(result.allowed, false, 'mutated recipient must not reach doPayment');
  assert.equal(executed, 0);
});
