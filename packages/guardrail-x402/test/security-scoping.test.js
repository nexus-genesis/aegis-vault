/**
 * P1-3 安全测试：空白白名单默认行为（fail-closed）与四种状态：
 *   unconfigured / deny-all / open / allowlist。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as x402 from '../src/index.js';

const SECRET = 'scoping-attack-secret';
const hmacSign = async (preimage) => crypto.createHmac('sha256', SECRET).update(preimage).digest('hex');

const payTo = '0x1111111111111111111111111111111111111111';
const payment = {
  amount: '5',
  payTo,
  asset: 'USDC',
  chain: 'base',
  purpose: 'api-credits',
  requestId: 'scope-1'
};

function makeGuardrail(policyOverrides = {}, options = {}) {
  return x402.createX402Guardrail({
    agentId: 'agent-scope',
    policy: {
      type: 'limit',
      maxPerTx: '1000',
      maxDaily: '1000',
      tierThresholds: { smallThreshold: '100000', largeThreshold: '200000' },
      ...policyOverrides
    },
    sign: hmacSign,
    ...options
  });
}

test('[P1-3] requireScoping=true: unconfigured allowlists are denied fail-closed', async () => {
  const guardrail = makeGuardrail({}, { requireScoping: true });
  const res = await guardrail.evaluatePayment({ ...payment, requestId: 'scope-unconfigured', idempotencyKey: 'scope-unconfigured' });
  assert.equal(res.decision, x402.DECISIONS.DENY);
  assert.match(res.reason, /allowedRecipients|allowedAssets|allowedChains/);
});

test('[P1-3] explicitly empty allowlist is deny-all even in legacy mode', async () => {
  const guardrail = makeGuardrail({ allowedRecipients: [], allowedAssets: ['USDC'], allowedChains: ['base'] });
  const res = await guardrail.evaluatePayment({ ...payment, requestId: 'scope-empty', idempotencyKey: 'scope-empty' });
  assert.equal(res.decision, x402.DECISIONS.DENY);
  assert.match(res.reason, /allowedRecipients/i);
});

test('[P1-3] explicit open ["*"] is allowed and marked policyScoped', async () => {
  const guardrail = makeGuardrail({
    allowedRecipients: ['*'],
    allowedAssets: ['*'],
    allowedChains: ['*']
  }, { requireScoping: true });
  const res = await guardrail.evaluatePayment({ ...payment, requestId: 'scope-open', idempotencyKey: 'scope-open' });
  assert.equal(res.decision, x402.DECISIONS.ALLOW, res.reason);
  assert.equal(res.snapshot.policyScoped, true);
});

test('[P1-3] explicit allowlist allows listed values and denies unlisted values', async () => {
  const guardrail = makeGuardrail({
    allowedRecipients: [payTo],
    allowedAssets: ['USDC'],
    allowedChains: ['base']
  }, { requireScoping: true });

  const ok = await guardrail.evaluatePayment({ ...payment, requestId: 'scope-list-ok', idempotencyKey: 'scope-list-ok' });
  assert.equal(ok.decision, x402.DECISIONS.ALLOW, ok.reason);

  const bad = await guardrail.evaluatePayment({
    ...payment,
    payTo: '0x2222222222222222222222222222222222222222',
    requestId: 'scope-list-bad',
    idempotencyKey: 'scope-list-bad'
  });
  assert.equal(bad.decision, x402.DECISIONS.DENY);
  assert.match(bad.reason, /allowedRecipients/i);
});
