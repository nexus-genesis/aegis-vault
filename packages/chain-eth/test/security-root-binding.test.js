/**
 * P1-2 任务 19：SmartAccount 强制根身份绑定 + 根撤销级联（本地真实 EVM 链 E2E）
 *
 * 链路：ML-DSA 根密钥 → RootIdentityRecord（链下验签）→ RootIdentityRegistry 链上注册
 *      → SmartAccount.bindRootRegistry → registerRootBoundSession（地址一致性）
 *      → executeFromAgent（根 active 时成功）→ registry.revokeRootIdentity
 *      → 执行被 RootBindingInactive 拒绝 → cascadeRootRevocation 物化 revoked。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { generateKeyPair } from 'aegis-vault';
import { createLocalChain } from './helpers/local-chain.mjs';
import {
  loadSmartAccountArtifact,
  loadRootIdentityRegistryArtifact,
  artifactMissingHint,
} from './helpers/load-artifact.mjs';
import {
  deploySmartAccount,
  createChainProvider,
} from '../src/chain-connection.js';
import {
  signSmartAccountIntent,
} from '../src/canonical.js';
import { deriveEthWalletFromPQC } from '../src/eth.js';
import {
  createRootIdentityRecord,
  verifyRootIdentityRecord,
  verifyRootIdentityForAddress,
  rootIdentityToRegistryArgs,
} from '../src/root-identity.js';

const artifact = loadSmartAccountArtifact();
const registryArtifact = loadRootIdentityRegistryArtifact();
const skipOnChain = artifact && registryArtifact
  ? false
  : `${artifactMissingHint()} / RootIdentityRegistry artifact missing`;

const OWNER_PK = '0x' + '21'.repeat(32);
const EMERGENCY_PK = '0x' + '22'.repeat(32);
const owner = new ethers.Wallet(OWNER_PK);
const emergency = new ethers.Wallet(EMERGENCY_PK);

const SESSION_ID = '0x' + 'ab'.repeat(32);
const WHITELIST = {
  allowedChains: ['ethereum'],
  allowedAssets: ['USDC'],
  allowedContracts: ['0x00000000000000000000000000000000000000a0'],
  allowedMethods: ['transfer'],
  allowedRecipients: ['0x00000000000000000000000000000000000000b0'],
};
const DIAG = (v) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x));

// ── Pure validation (no chain) ────────────────────────────────────────────

test('[P1-2/任务19] ChainConnection 根绑定方法输入校验（无链 fail-closed）', async () => {
  // 仅验证早期参数校验分支（不触发 ethers contract 调用）。
  const { ChainConnection } = await import('../src/chain-connection.js');
  const conn = new ChainConnection({ contract: {}, address: '0x' + '00'.repeat(20) });
  let res = await conn.bindRootRegistry({ registry: '0x0' });
  assert.equal(res.ok, false);
  assert.match(res.reason, /registry must be a non-zero 20-byte address/);
  res = await conn.registerRootBoundSession({
    sessionId: SESSION_ID, agentId: 'a', agentEvmAddress: '0x' + '11'.repeat(20),
    issuedAt: 1, expiresAt: 2, maxPerTx: 1, maxDaily: 1, rootId: '0x0',
  });
  assert.equal(res.ok, false);
  assert.match(res.reason, /rootId must be 32-byte hex/);
  res = await conn.cascadeRootRevocation({ rootId: '0x0' });
  assert.equal(res.ok, false);
  assert.match(res.reason, /rootId must be 32-byte hex/);
});

// ── On-chain E2E ──────────────────────────────────────────────────────────

test('[P1-2/任务19] 根身份绑定会话 → 根撤销立即失效 → 级联物化 revoked', { skip: skipOnChain }, async () => {
  const chain = await createLocalChain({
    funded: [{ address: owner.address, balance: 10n ** 18n }],
  });
  try {
    const provider = createChainProvider(chain.url);
    const ownerSigner = owner.connect(provider);
    const nowSec = Math.floor(Date.now() / 1000);
    const issuedAtSec = nowSec - 60;
    const expiresAtSec = nowSec + 3600;

    // 1) 生成 ML-DSA 根身份记录并链下验签（PQC 根只作为链下签名声明）
    const kp = await generateKeyPair();
    const derived = deriveEthWalletFromPQC(kp.privateKey);
    const record = createRootIdentityRecord({
      pqcPrivateKey: kp.privateKey,
      pqcPublicKey: kp.publicKey,
      issuedAt: issuedAtSec,
      expiresAt: expiresAtSec,
    });
    const v = await verifyRootIdentityRecord(record, { now: nowSec });
    assert.equal(v.ok, true, v.errors.join('; '));
    const forAddr = await verifyRootIdentityForAddress(record, derived.address, { now: nowSec });
    assert.equal(forAddr.ok, true, forAddr.errors.join('; '));

    // 2) 部署 RootIdentityRegistry 并链上注册根记录（deployer = registryKey）
    const registry = await new ethers.ContractFactory(
      registryArtifact.abi,
      registryArtifact.bytecode.object,
      ownerSigner,
    ).deploy();
    await registry.waitForDeployment();
    const registryAddress = await registry.getAddress();
    const regArgs = rootIdentityToRegistryArgs(record);
    await (await registry.registerRootIdentity(
      regArgs.rootId,
      regArgs.recordHash,
      regArgs.ethAddress,
      regArgs.solAddress,
      regArgs.derivationVersion,
      regArgs.issuedAt,
      regArgs.expiresAt,
    )).wait();
    assert.equal(await registry.isRootActive(regArgs.rootId), true);

    // 3) 部署 SmartAccount，绑定 registry（绑定后 legacy registerSession 禁用）
    const dep = await deploySmartAccount({
      provider,
      signer: ownerSigner,
      abi: artifact.abi,
      bytecode: artifact.bytecode.object,
      owner: owner.address,
      emergencyKey: emergency.address,
      accountMaxDaily: 1_000_000n,
    });
    assert.equal(dep.ok, true, dep.reason ?? 'deploy failed');
    const conn = dep.connection;

    const bind = await conn.bindRootRegistry({ registry: registryAddress, signer: ownerSigner });
    assert.equal(bind.ok, true, DIAG(bind));
    assert.equal((await conn.rootRegistry()).toLowerCase(), registryAddress.toLowerCase());

    const legacy = await conn.registerSession({
      sessionId: SESSION_ID,
      agentId: 'agent-legacy',
      agentEvmAddress: derived.address,
      issuedAt: issuedAtSec * 1000,
      expiresAt: expiresAtSec * 1000,
      maxPerTx: 100n,
      maxDaily: 500n,
      whitelist: WHITELIST,
      signer: ownerSigner,
    });
    assert.equal(legacy.ok, false);
    assert.equal(legacy.errorName, 'RootBindingRequired', DIAG(legacy));

    // 4) 根地址不匹配必须被链上拒绝
    const otherKp = await generateKeyPair();
    const otherRec = createRootIdentityRecord({
      pqcPrivateKey: otherKp.privateKey,
      pqcPublicKey: otherKp.publicKey,
      issuedAt: issuedAtSec,
      expiresAt: expiresAtSec,
    });
    const otherArgs = rootIdentityToRegistryArgs(otherRec);
    await (await registry.registerRootIdentity(
      otherArgs.rootId, otherArgs.recordHash, otherArgs.ethAddress, otherArgs.solAddress,
      otherArgs.derivationVersion, otherArgs.issuedAt, otherArgs.expiresAt,
    )).wait();
    const mismatch = await conn.registerRootBoundSession({
      sessionId: SESSION_ID,
      agentId: 'agent-mismatch',
      agentEvmAddress: derived.address,
      issuedAt: issuedAtSec * 1000,
      expiresAt: expiresAtSec * 1000,
      maxPerTx: 100n,
      maxDaily: 500n,
      whitelist: WHITELIST,
      rootId: otherRec.rootId,
      signer: ownerSigner,
    });
    assert.equal(mismatch.ok, false);
    assert.equal(mismatch.errorName, 'RootAddressMismatch', DIAG(mismatch));

    // 5) 正确绑定根记录 + 注册会话
    const reg = await conn.registerRootBoundSession({
      sessionId: SESSION_ID,
      agentId: 'agent-bound',
      agentEvmAddress: derived.address,
      issuedAt: issuedAtSec * 1000,
      expiresAt: expiresAtSec * 1000,
      maxPerTx: 100n,
      maxDaily: 500n,
      whitelist: WHITELIST,
      rootId: record.rootId,
      signer: ownerSigner,
    });
    assert.equal(reg.ok, true, DIAG(reg));
    assert.equal((await conn.sessionRootId(SESSION_ID)).toLowerCase(), record.rootId.toLowerCase());
    assert.equal(await conn.isSessionRootActive(SESSION_ID), true);
    assert.equal((await conn.rootSessions(record.rootId)).length, 1);
    assert.ok((await conn.sessionMaxLoss(SESSION_ID)) > 0n);

    const sessionMeta = {
      sessionId: SESSION_ID,
      agentId: 'agent-bound',
      issuedAt: issuedAtSec * 1000,
      expiresAt: expiresAtSec * 1000,
    };
    const domain = await conn.domain();
    const signIntent = (nonce) => signSmartAccountIntent({
      session: sessionMeta,
      intent: {
        action: 'transfer', chain: 'ethereum', asset: 'USDC', amount: '25',
        recipient: '0x00000000000000000000000000000000000000b0',
        contract: '0x00000000000000000000000000000000000000a0',
        method: 'transfer', nonce: String(nonce),
      },
      privateKeyHex: `0x${derived.privateKeyHex}`,
      domain,
    });

    // 6) 根 active → 执行成功
    const first = signIntent(1);
    const exec = await conn.executeFromAgent({
      payload: first.payload,
      signature: first.signature,
      signer: ownerSigner,
    });
    assert.equal(exec.ok, true, DIAG(exec));
    assert.equal(await conn.sessionLastNonce(SESSION_ID), 1n);

    // 7) 根撤销 → 执行立即被运行时级联拒绝（无需先调 cascade）
    await (await registry.revokeRootIdentity(record.rootId)).wait();
    assert.equal(await conn.isSessionRootActive(SESSION_ID), false);
    assert.equal(await conn.sessionMaxLoss(SESSION_ID), 0n);

    const second = signIntent(2);
    const blocked = await conn.simulateExecuteFromAgent({
      payload: second.payload,
      signature: second.signature,
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.errorName, 'RootBindingInactive', DIAG(blocked));
    assert.equal((await conn.contract.sessions(SESSION_ID)).revoked, false);

    // 8) 权限开放级联物化 revoked；之后执行报 SessionRevokedError
    const cascaded = await conn.cascadeRootRevocation({
      rootId: record.rootId,
      signer: ownerSigner,
    });
    assert.equal(cascaded.ok, true, DIAG(cascaded));
    assert.equal((await conn.contract.sessions(SESSION_ID)).revoked, true);
    assert.equal(await conn.isSessionRootActive(SESSION_ID), false);

    const revokedExec = await conn.executeFromAgent({
      payload: second.payload,
      signature: second.signature,
      signer: ownerSigner,
    });
    assert.equal(revokedExec.ok, false);
    assert.equal(revokedExec.errorName, 'SessionRevokedError', DIAG(revokedExec));

    // 幂等：再次级联仍成功且不重复计数（交易本身成功）
    const again = await conn.cascadeRootRevocation({ rootId: record.rootId, signer: ownerSigner });
    assert.equal(again.ok, true, DIAG(again));
  } finally {
    await chain.stop();
  }
});

test('[P1-2/任务19] 未绑定 registry 的账户拒绝 registerRootBoundSession', { skip: skipOnChain }, async () => {
  const chain = await createLocalChain({
    funded: [{ address: owner.address, balance: 10n ** 18n }],
  });
  try {
    const provider = createChainProvider(chain.url);
    const ownerSigner = owner.connect(provider);
    const dep = await deploySmartAccount({
      provider,
      signer: ownerSigner,
      abi: artifact.abi,
      bytecode: artifact.bytecode.object,
      owner: owner.address,
      emergencyKey: emergency.address,
      accountMaxDaily: 1_000_000n,
    });
    assert.equal(dep.ok, true, dep.reason ?? 'deploy failed');
    const nowMs = Math.floor(Date.now() / 1000) * 1000;
    const res = await dep.connection.registerRootBoundSession({
      sessionId: SESSION_ID,
      agentId: 'agent-x',
      agentEvmAddress: '0x' + '11'.repeat(20),
      issuedAt: nowMs,
      expiresAt: nowMs + 3600_000,
      maxPerTx: 100n,
      maxDaily: 500n,
      whitelist: WHITELIST,
      rootId: '0x' + 'cd'.repeat(32),
      signer: ownerSigner,
    });
    assert.equal(res.ok, false);
    assert.equal(res.errorName, 'RootRegistryNotBound', DIAG(res));
  } finally {
    await chain.stop();
  }
});
