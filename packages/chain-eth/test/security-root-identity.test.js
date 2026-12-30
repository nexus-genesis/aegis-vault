/**
 * P1-2 方案 B：RootIdentityRecord 离线格式 / PQC 根签名 / 轮换撤销字段测试。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair } from 'aegis-vault';
import {
  ROOT_IDENTITY_SCHEME,
  ROOT_IDENTITY_SCHEME_VERSION,
  ROOT_IDENTITY_DERIVATION_VERSION,
  computeRootId,
  canonicalRootIdentityPayload,
  hashRootIdentityRecord,
  createRootIdentityRecord,
  verifyRootIdentityRecord,
  verifyRootIdentityForAddress,
  rootIdentityToRegistryArgs,
} from '../src/root-identity.js';
import { deriveEthWalletFromPQC } from '../src/eth.js';

const ISSUED = 1_700_000_000;
const EXPIRES = 1_700_100_000;

test('[P1-2/方案B] 生成并验证 ML-DSA 根签名记录，字段与派生地址一致', async () => {
  const kp = await generateKeyPair();
  const derived = deriveEthWalletFromPQC(kp.privateKey);
  const record = createRootIdentityRecord({
    pqcPrivateKey: kp.privateKey,
    pqcPublicKey: kp.publicKey,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
    solAddress: '0x' + 'ab'.repeat(32),
  });
  assert.equal(record.scheme, ROOT_IDENTITY_SCHEME);
  assert.equal(record.schemeVersion, ROOT_IDENTITY_SCHEME_VERSION);
  assert.equal(record.derivationVersion, ROOT_IDENTITY_DERIVATION_VERSION);
  assert.equal(record.rootId, computeRootId({ pqcPublicKey: record.pqcPublicKey }));
  assert.equal(record.ethAddress, derived.address.toLowerCase());
  assert.equal(record.solAddress, '0x' + 'ab'.repeat(32));
  assert.equal(record.rootSignature.length, 2 + 2420 * 2);

  const v = await verifyRootIdentityRecord(record, { now: ISSUED + 100 });
  assert.equal(v.ok, true, v.errors.join('; '));
  assert.equal(v.rootId, record.rootId);
  assert.equal(v.recordHash, hashRootIdentityRecord(record));
  assert.equal(v.ethAddress, record.ethAddress);

  // 验证以会话地址绑定（可选 off-chain gate）
  const forAddr = await verifyRootIdentityForAddress(record, derived.address, { now: ISSUED + 100 });
  assert.equal(forAddr.ok, true, forAddr.errors.join('; '));
  const wrongAddr = await verifyRootIdentityForAddress(record, '0x' + '99'.repeat(20), { now: ISSUED + 100 });
  assert.equal(wrongAddr.ok, false);
  assert.ok(wrongAddr.errors.some((e) => /does not match/.test(e)));
});

test('[P1-2/方案B] 篡改签名覆盖字段或签名本身均被检测', async () => {
  const kp = await generateKeyPair();
  const record = createRootIdentityRecord({
    pqcPrivateKey: kp.privateKey,
    pqcPublicKey: kp.publicKey,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
  });
  const now = ISSUED + 100;

  const tamperedEth = { ...record, ethAddress: '0x' + '11'.repeat(20) };
  let v = await verifyRootIdentityRecord(tamperedEth, { now });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => /signature/.test(e)));

  const tamperedExpiry = { ...record, expiresAt: EXPIRES + 999 };
  v = await verifyRootIdentityRecord(tamperedExpiry, { now });
  assert.equal(v.ok, false);

  const tamperedDerivation = { ...record, derivationVersion: 2 };
  v = await verifyRootIdentityRecord(tamperedDerivation, { now });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => /derivationVersion/.test(e)));

  const tamperedSig = { ...record, rootSignature: record.rootSignature.slice(0, -2) + '00' };
  v = await verifyRootIdentityRecord(tamperedSig, { now });
  assert.equal(v.ok, false);

  const tamperedPub = { ...record, pqcPublicKey: '0x' + '00'.repeat(1312) };
  v = await verifyRootIdentityRecord(tamperedPub, { now });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => /rootId|signature/.test(e)));
});

test('[P1-2/方案B] 过期/未生效时间窗口校验与 checkTime 关闭', async () => {
  const kp = await generateKeyPair();
  const record = createRootIdentityRecord({
    pqcPrivateKey: kp.privateKey,
    pqcPublicKey: kp.publicKey,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
  });
  let v = await verifyRootIdentityRecord(record, { now: ISSUED - 1 });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => /not yet valid/.test(e)));

  v = await verifyRootIdentityRecord(record, { now: EXPIRES + 1 });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => /expired/.test(e)));

  // checkTime=false 只验签名/结构（用于历史记录审计）
  v = await verifyRootIdentityRecord(record, { now: EXPIRES + 1, checkTime: false });
  assert.equal(v.ok, true, v.errors.join('; '));
});

test('[P1-2/方案B] 轮换记录 supersedes 纳入签名与 recordHash', async () => {
  const oldKp = await generateKeyPair();
  const newKp = await generateKeyPair();
  const oldRec = createRootIdentityRecord({
    pqcPrivateKey: oldKp.privateKey, pqcPublicKey: oldKp.publicKey,
    issuedAt: ISSUED, expiresAt: EXPIRES,
  });
  const newRec = createRootIdentityRecord({
    pqcPrivateKey: newKp.privateKey, pqcPublicKey: newKp.publicKey,
    issuedAt: ISSUED + 10, expiresAt: EXPIRES + 1000,
    supersedes: oldRec.rootId,
  });
  assert.equal(newRec.supersedes, oldRec.rootId);
  const v = await verifyRootIdentityRecord(newRec, { now: ISSUED + 20 });
  assert.equal(v.ok, true, v.errors.join('; '));

  // 篡改 supersedes 必须破坏签名
  const forged = { ...newRec, supersedes: '0x' + '00'.repeat(32) };
  const vf = await verifyRootIdentityRecord(forged, { now: ISSUED + 20 });
  assert.equal(vf.ok, false);
  assert.notEqual(hashRootIdentityRecord(forged), hashRootIdentityRecord(newRec));
  assert.notEqual(canonicalRootIdentityPayload(forged), canonicalRootIdentityPayload(newRec));
});

test('[P1-2/方案B] registry 调用参数：recordHash 承诺/零值 solAddress/确定性', async () => {
  const kp = await generateKeyPair();
  const record = createRootIdentityRecord({
    pqcPrivateKey: kp.privateKey,
    pqcPublicKey: kp.publicKey,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
  });
  const args = rootIdentityToRegistryArgs(record);
  assert.equal(args.rootId, record.rootId);
  assert.equal(args.recordHash, hashRootIdentityRecord(record));
  assert.match(args.recordHash, /^0x[0-9a-f]{64}$/);
  assert.equal(args.ethAddress, record.ethAddress);
  assert.equal(args.solAddress, '0x' + '00'.repeat(32));
  assert.equal(args.derivationVersion, 1);
  assert.equal(args.issuedAt, ISSUED);
  assert.equal(args.expiresAt, EXPIRES);
  assert.equal(args.supersedes, null);
  assert.deepEqual(rootIdentityToRegistryArgs(record), args);
});
