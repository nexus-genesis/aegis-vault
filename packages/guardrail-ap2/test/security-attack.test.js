/**
 * P0-1 攻击测试：AP2 Mandate 金额/资产/收款人/链/明细必须与授权快照绑定。
 *
 * 每个用例模拟一种攻击方行为：篡改金额、替换币种/资产、替换收款人、替换链、
 * 篡改订单明细，或使用重新签名的伪造 Mandate 试图通过 verifyCosignature。
 * 正确行为是拒绝（构造阶段抛错，或验证阶段 ok:false）。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createAp2MandateBuilder, snapshotHash, mandatePayloadHash } from '../src/index.js';

const SECRET = Buffer.alloc(32, 0x6b);
const sign = async (preimage) => crypto.createHmac('sha256', SECRET).update(preimage).digest('hex');
const verify = async (preimage, signature) =>
  crypto.createHmac('sha256', SECRET).update(preimage).digest('hex') === signature;

const ALLOW_SNAPSHOT = {
  v: 1,
  kind: 'x402.payment.authorization',
  agentId: 'agent-attack',
  amount: '100',
  asset: 'USDC',
  payTo: '0x1111111111111111111111111111111111111111',
  chain: 'base',
  purpose: 'api-credits',
  requestId: 'req-100',
  tier: 'small-auto',
  decision: 'allow',
  nonce: 'n-100',
  at: Date.now() - 1_000,
  expiresAt: Date.now() + 300_000,
  signature: 'snapshot-signature'
};

// 与 src/index.js 相同的确定性序列化，用于模拟“重新签名后的伪造 Mandate”。
function canonicalize(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalize).join(',')}]`;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`;
}

async function resignCosignature(mandate, snapshot) {
  const aegis = { ...mandate.aegis };
  delete aegis.cosignature;
  const payload_hash = mandatePayloadHash({ ...mandate, aegis });
  const snapshot_hash = snapshotHash(snapshot);
  const signed_at = Date.now();
  const preimage = canonicalize({ payload_hash, snapshot_hash, signed_at });
  const signature = await sign(preimage);
  return {
    ...mandate,
    aegis: { ...aegis, cosignature: { payload_hash, snapshot_hash, signed_at, signature } }
  };
}

test('[P0-1] checkout mandate refuses ctx.total overriding snapshot.amount (100 -> 101 / 1000)', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  await assert.rejects(
    () => builder.toCheckoutMandate(ALLOW_SNAPSHOT, { total: '101' }),
    /total|amount/i
  );
  await assert.rejects(
    () => builder.toCheckoutMandate(ALLOW_SNAPSHOT, { total: '1000' }),
    /total|amount/i
  );
});

test('[P0-1] checkout mandate refuses contents whose sum does not equal the authorized amount', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  await assert.rejects(
    () => builder.toCheckoutMandate(ALLOW_SNAPSHOT, {
      total: '100',
      contents: [
        { id: 'sku-1', label: 'A', price: '60' },
        { id: 'sku-2', label: 'B', price: '50' } // 60 + 50 = 110 != 100
      ]
    }),
    /contents|sum|total/i
  );
});

test('[P0-1] checkout mandate accepts a consistent total and contents (no over-blocking)', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toCheckoutMandate(ALLOW_SNAPSHOT, {
    total: '100',
    contents: [
      { id: 'sku-1', label: 'A', price: '40' },
      { id: 'sku-2', label: 'B', price: '60' }
    ]
  });
  assert.equal(mandate.checkout.total, '100');
});

test('[P0-1] verifyCosignature rejects a re-signed payment mandate with amount 101 != snapshot 100', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toPaymentMandate(ALLOW_SNAPSHOT, {});
  const forged = structuredClone(mandate);
  forged.payment_mandate.payment_details.total = '101';
  const reSigned = await resignCosignature(forged, ALLOW_SNAPSHOT);

  const res = await builder.verifyCosignature(reSigned, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false, 'a valid cosignature over a mismatched amount must not pass');
  assert.match(res.errors.join('; '), /total|amount/i);
});

test('[P0-1] verifyCosignature rejects a re-signed payment mandate with currency/asset mismatch', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toPaymentMandate(ALLOW_SNAPSHOT, {});
  const forged = structuredClone(mandate);
  forged.payment_mandate.payment_details.currency = 'USDT';
  const reSigned = await resignCosignature(forged, ALLOW_SNAPSHOT);

  const res = await builder.verifyCosignature(reSigned, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false);
  assert.match(res.errors.join('; '), /currency|asset/i);
});

test('[P0-1] verifyCosignature rejects a re-signed payment mandate with a substituted recipient', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toPaymentMandate(ALLOW_SNAPSHOT, {});
  const forged = structuredClone(mandate);
  forged.payment_mandate.payment_details.recipient = '0x2222222222222222222222222222222222222222';
  const reSigned = await resignCosignature(forged, ALLOW_SNAPSHOT);

  const res = await builder.verifyCosignature(reSigned, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false);
  assert.match(res.errors.join('; '), /recipient|payTo/i);
});

test('[P0-1] verifyCosignature rejects a re-signed payment mandate with an asset-contract substitution', async () => {
  const tokenSnapshot = {
    ...ALLOW_SNAPSHOT,
    asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  };
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toPaymentMandate(tokenSnapshot, {});
  const forged = structuredClone(mandate);
  forged.payment_mandate.payment_details.currency = '0x0000000000000000000000000000000000000BAD';
  const reSigned = await resignCosignature(forged, tokenSnapshot);

  const res = await builder.verifyCosignature(reSigned, { snapshot: tokenSnapshot });
  assert.equal(res.ok, false);
  assert.match(res.errors.join('; '), /currency|asset/i);
});

test('[P0-1] verifyCosignature rejects a re-signed payment mandate with chain substitution', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toPaymentMandate(ALLOW_SNAPSHOT, {});
  const forged = structuredClone(mandate);
  forged.payment_mandate.payment_details.chain = 'ethereum';
  const reSigned = await resignCosignature(forged, ALLOW_SNAPSHOT);

  const res = await builder.verifyCosignature(reSigned, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false);
  assert.match(res.errors.join('; '), /chain/i);
});

test('[P0-1] tampering with checkout contents while keeping the original signature is rejected', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toCheckoutMandate(ALLOW_SNAPSHOT, {
    total: '100',
    contents: [
      { id: 'sku-1', label: 'A', price: '40' },
      { id: 'sku-2', label: 'B', price: '60' }
    ]
  });
  const tampered = structuredClone(mandate);
  tampered.checkout.contents[0].price = '90'; // 原签名，未重签
  const res = await builder.verifyCosignature(tampered, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false);
  assert.match(res.errors.join('; '), /payload hash mismatch/i);
});

test('[P0-1] a re-signed checkout mandate with contents sum mismatch is rejected', async () => {
  const builder = createAp2MandateBuilder({ sign, verify });
  const mandate = await builder.toCheckoutMandate(ALLOW_SNAPSHOT, {
    total: '100',
    contents: [
      { id: 'sku-1', label: 'A', price: '40' },
      { id: 'sku-2', label: 'B', price: '60' }
    ]
  });
  const forged = structuredClone(mandate);
  forged.checkout.contents[0].price = '90'; // 90 + 60 = 150 != 100
  const reSigned = await resignCosignature(forged, ALLOW_SNAPSHOT);

  const res = await builder.verifyCosignature(reSigned, { snapshot: ALLOW_SNAPSHOT });
  assert.equal(res.ok, false, 'contents sum mismatch must be rejected even with a valid cosignature');
  assert.match(res.errors.join('; '), /contents|sum|total/i);
});
