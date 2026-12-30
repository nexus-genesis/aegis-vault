/**
 * 任务 9（P1-5 / R-P1-5-REVOKE）：MCP 特权刹车工具调用方认证 + 二次审批测试。
 *
 * 覆盖：
 *   - 配置 preflight（缺失/非法 approver、短 token、非法 TTL；assert 抛错）；
 *   - isBrakeProtectionRequired（非 local / 保护 env / production strict）；
 *   - callerToken 常量时间校验与错误不回显 token；
 *   - 独立审批人签名绑定 action/accountId/contractAddress/actor/sessionId/nonce/expiresAt；
 *   - 审批过期、TTL 过长、错签名/错审批人、审批人等于 owner/emergency、重放；
 *   - 工具处理器：缺/错 callerToken、缺/错 approval 均广播前拒绝；合法审批冻结/撤销成功并写审计（callerId/approvalNonce）；重放拒绝；审批动作/会话不匹配拒绝。
 */
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ethers } from 'ethers';
import { createServer, __resetSmartAccountForTest } from '../src/server.js';
import { listAudit } from '../src/audit-log.js';
import {
  BRAKE_APPROVAL_DOMAIN,
  DEFAULT_BRAKE_APPROVAL_TTL_MS,
  isBrakeProtectionRequired,
  brakeProtectionConfigErrors,
  assertBrakeProtectionReady,
  verifyBrakeCallerToken,
  resolveBrakeCallerAuthMode,
  resolveBrakeRateLimitConfig,
  consumeBrakeRateLimit,
  buildBrakeApprovalMessage,
  verifyBrakeApproval,
  consumeBrakeApproval,
  normalizeApprovalSessionId,
  normalizeBrakeReduceLimits,
  brakeReduceLimitApprovalParams,
} from '../src/brake-approval.js';
import {
  consumeBrakeApprovalNonce,
  consumeSqliteBrakeApprovalNonce,
} from '../src/brake-nonce-store.js';

process.env.CHAIN_ALLOW_LOCAL = '1';

const OWNER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'; // anvil #0
const EMERGENCY_PK = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d'; // anvil #1
const SESSION_ID = '0x' + 'ab'.repeat(32);
const SESSION_ID_2 = '0x' + 'cd'.repeat(32);
const AGENT_ID = 'brake-approval-agent';
const AGENT_PK = '0x' + '11'.repeat(32);
const ISSUED_AT = Date.now() - 1000;
const EXPIRES_AT = Date.now() + 3600_000;
const CALLER_TOKEN = 'test-caller-token-123456';
const CALLER_ID = 'ops-caller-1';
const approver = ethers.Wallet.createRandom();
const ownerAddr = new ethers.Wallet(OWNER_PK).address;
const emergencyAddr = new ethers.Wallet(EMERGENCY_PK).address;

const WHITELIST = {
  allowedChains: ['ethereum'],
  allowedAssets: ['USDC'],
  allowedContracts: ['0x00000000000000000000000000000000000000a0'],
  allowedMethods: ['transfer'],
  allowedRecipients: ['0x00000000000000000000000000000000000000b0'],
};

const READ_ABI = [
  'function frozen() view returns (bool)',
  'function paused() view returns (bool)',
  'function sessions(bytes32) view returns (bytes32 id, string agentId, address agentEvmAddress, uint256 issuedAt, uint256 expiresAt, uint256 maxPerTx, uint256 maxDaily, bool revoked)',
];

const savedEnv = {};
const BRAKE_ENV_KEYS = [
  'MCP_BRAKE_APPROVER_ADDRESS', 'MCP_BRAKE_CALLER_TOKEN', 'MCP_BRAKE_CALLER_ID',
  'MCP_BRAKE_APPROVAL_TTL_MS', 'MCP_BRAKE_REQUIRE_APPROVAL', 'MCP_BRAKE_NONCE_STORE_FILE',
  'MCP_BRAKE_NONCE_STORE_REDIS_URL', 'MCP_BRAKE_ALLOW_LEGACY_LOCAL',
  'MCP_BRAKE_CALLER_AUTH_MODE', 'MCP_BRAKE_RATE_LIMIT_MAX', 'MCP_BRAKE_RATE_LIMIT_WINDOW_MS',
  'MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES', 'MCP_BRAKE_CALLER_TOKEN_PREVIOUS',
];
const NONCE_TMP_DIR = mkdtempSync(join(tmpdir(), 'brake-nonce-'));
const NONCE_DB_FILE = join(NONCE_TMP_DIR, 'nonces.sqlite');

let server;
let client;

before(async () => {
  for (const k of BRAKE_ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
  process.env.MCP_BRAKE_CALLER_TOKEN = CALLER_TOKEN;
  process.env.MCP_BRAKE_CALLER_ID = CALLER_ID;
  process.env.MCP_BRAKE_NONCE_STORE_FILE = NONCE_DB_FILE;
  __resetSmartAccountForTest();
  server = createServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  client = new Client({ name: 'test-brake-approval', version: '1.0.0' }, { capabilities: {} });
  await client.connect(clientTransport);
});

beforeEach(() => {
  __resetSmartAccountForTest();
  process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
  process.env.MCP_BRAKE_CALLER_TOKEN = CALLER_TOKEN;
  process.env.MCP_BRAKE_CALLER_ID = CALLER_ID;
  process.env.MCP_BRAKE_NONCE_STORE_FILE = NONCE_DB_FILE;
  delete process.env.MCP_BRAKE_APPROVAL_TTL_MS;
  delete process.env.MCP_BRAKE_NONCE_STORE_REDIS_URL;
  delete process.env.MCP_BRAKE_ALLOW_LEGACY_LOCAL;
  delete process.env.MCP_BRAKE_CALLER_AUTH_MODE;
  delete process.env.MCP_BRAKE_RATE_LIMIT_MAX;
  delete process.env.MCP_BRAKE_RATE_LIMIT_WINDOW_MS;
  delete process.env.MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES;
  delete process.env.MCP_BRAKE_CALLER_TOKEN_PREVIOUS;
});

after(async () => {
  try { await client?.close(); } catch { /* ignore */ }
  try { await server?.close(); } catch { /* ignore */ }
  __resetSmartAccountForTest();
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try { rmSync(NONCE_TMP_DIR, { recursive: true, force: true }); } catch { /* best-effort */ }
});

async function callTool(name, args = {}) {
  const res = await client.callTool({ name, arguments: args });
  return { ...JSON.parse(res.content[0].text), isError: Boolean(res.isError) };
}

async function setupAccount() {
  const { addressForPrivateKey } = await import('aegis-chain-eth');
  const out = await callTool('smart_account_setup', {
    owner: OWNER_PK,
    emergencyKey: EMERGENCY_PK,
    sessionId: SESSION_ID,
    agentId: AGENT_ID,
    agentEvmAddress: addressForPrivateKey(AGENT_PK),
    issuedAt: ISSUED_AT,
    expiresAt: EXPIRES_AT,
    maxPerTx: '100',
    maxDaily: '500',
    ...WHITELIST,
  });
  assert.equal(out.success, true, `setup failed: ${JSON.stringify(out)}`);
  return out;
}

async function readChain(chainUrl, contractAddress, fn) {
  const provider = new ethers.JsonRpcProvider(chainUrl);
  try {
    const contract = new ethers.Contract(contractAddress, READ_ABI, provider);
    return await fn(contract);
  } finally {
    try { provider.destroy(); } catch { /* ignore */ }
  }
}

async function chainRpc(chainUrl, method, params = []) {
  const response = await fetch(chainUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = await response.json();
  if (body.error) throw new Error(`${method} failed: ${JSON.stringify(body.error)}`);
  return body.result;
}

/** 推进本地 anvil 链时间（秒）并出块。 */
async function advanceChainTime(chainUrl, seconds) {
  await chainRpc(chainUrl, 'evm_increaseTime', [seconds]);
  await chainRpc(chainUrl, 'evm_mine', []);
}

async function signApproval({
  action, accountId, contractAddress, actor, sessionId = '',
  nonce = `nonce-${crypto.randomUUID()}`,
  expiresAt = Date.now() + 60_000,
  signer = approver,
  params,
} = {}) {
  const message = buildBrakeApprovalMessage({
    action, accountId, contractAddress, actor, sessionId, nonce, expiresAt, params,
  });
  const signature = await signer.signMessage(message);
  return { approval: { nonce, expiresAt, signature }, nonce, message };
}

// ─── 纯函数/协议测试 ─────────────────────────────────────────────────────

test('[任务9/14] 生产 preflight 配置枚举与强制策略边界（默认强制，legacy 需显式 opt-in）', () => {
  // 任务 14：local 默认也必须认证+审批；仅显式 opt-in 且无任何保护 env 时允许 legacy
  assert.equal(isBrakeProtectionRequired({}, 'local'), true);
  assert.equal(isBrakeProtectionRequired({}, 'testnet'), true);
  assert.equal(isBrakeProtectionRequired({}, 'production'), true);
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1' }, 'local'),
    false,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1' }, 'testnet'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', NODE_ENV: 'production' }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', AUDIT_PRODUCTION_STRICT: '1' }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_REQUIRE_APPROVAL: '1' }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_APPROVER_ADDRESS: approver.address }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({ MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({
      MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_NONCE_STORE_FILE: NONCE_DB_FILE,
    }, 'local'),
    true,
  );
  assert.equal(
    isBrakeProtectionRequired({
      MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_NONCE_STORE_REDIS_URL: 'redis://127.0.0.1:6379',
    }, 'local'),
    true,
  );
  assert.equal(isBrakeProtectionRequired({ MCP_BRAKE_REQUIRE_APPROVAL: '1' }, 'local'), true);
  assert.equal(isBrakeProtectionRequired({ NODE_ENV: 'production' }, 'local'), true);
  assert.equal(isBrakeProtectionRequired({ AUDIT_PRODUCTION_STRICT: '1' }, 'local'), true);
  assert.equal(isBrakeProtectionRequired({ MCP_BRAKE_APPROVER_ADDRESS: approver.address }, 'local'), true);
  assert.equal(isBrakeProtectionRequired({ MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN }, 'local'), true);

  const emptyErrors = brakeProtectionConfigErrors({});
  assert.equal(emptyErrors.length, 3);
  assert.ok(emptyErrors.some((e) => /MCP_BRAKE_APPROVER_ADDRESS/.test(e)));
  assert.ok(emptyErrors.some((e) => /MCP_BRAKE_CALLER_TOKEN/.test(e)));
  assert.ok(emptyErrors.some((e) => /MCP_BRAKE_NONCE_STORE_FILE/.test(e)));

  const bad = brakeProtectionConfigErrors({
    MCP_BRAKE_APPROVER_ADDRESS: '0x1234',
    MCP_BRAKE_CALLER_TOKEN: 'short',
    MCP_BRAKE_APPROVAL_TTL_MS: '9999999999',
    MCP_BRAKE_NONCE_STORE_FILE: NONCE_DB_FILE,
  });
  assert.equal(bad.length, 3);
  assert.ok(bad.some((e) => /valid address/.test(e)));
  assert.ok(bad.some((e) => /at least 16/.test(e)));
  assert.ok(bad.some((e) => /positive integer/.test(e)));

  const valid = {
    MCP_BRAKE_APPROVER_ADDRESS: approver.address,
    MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN,
    MCP_BRAKE_NONCE_STORE_FILE: NONCE_DB_FILE,
  };
  assert.deepEqual(brakeProtectionConfigErrors(valid), []);
  assert.deepEqual(assertBrakeProtectionReady(valid), { ok: true });
  const validWithTtl = { ...valid, MCP_BRAKE_APPROVAL_TTL_MS: String(DEFAULT_BRAKE_APPROVAL_TTL_MS) };
  assert.deepEqual(brakeProtectionConfigErrors(validWithTtl), []);

  // 其他项齐全但缺 nonce 存储路径 → 仍拒绝（生产不得退回进程内存 Map）
  const missingStore = brakeProtectionConfigErrors({
    MCP_BRAKE_APPROVER_ADDRESS: approver.address,
    MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN,
  });
  assert.equal(missingStore.length, 1);
  assert.match(missingStore[0], /MCP_BRAKE_NONCE_STORE_FILE/);

  let caught;
  try { assertBrakeProtectionReady({}); } catch (err) { caught = err; }
  assert.ok(caught);
  assert.equal(caught.code, 'BRAKE_PROTECTION_CONFIG_INVALID');
  assert.equal(caught.errors.length, 3);
});

test('[任务9] callerToken 认证：缺失/错误/正确与 token 不泄露', () => {
  const env = { MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN, MCP_BRAKE_CALLER_ID: CALLER_ID };
  assert.deepEqual(verifyBrakeCallerToken(CALLER_TOKEN, env), { callerId: CALLER_ID });
  assert.throws(() => verifyBrakeCallerToken(undefined, env), (e) => e.code === 'CALLER_AUTH_REQUIRED');
  assert.throws(() => verifyBrakeCallerToken('wrong-token', env), (e) => {
    assert.equal(e.code, 'CALLER_AUTH_INVALID');
    assert.equal(e.message.includes(CALLER_TOKEN), false);
    assert.equal(e.message.includes('wrong-token'), false);
    return true;
  });
  assert.throws(() => verifyBrakeCallerToken(CALLER_TOKEN, {}), (e) => e.code === 'CALLER_AUTH_NOT_CONFIGURED');
  assert.throws(() => verifyBrakeCallerToken(CALLER_TOKEN, { MCP_BRAKE_CALLER_TOKEN: 'short' }), (e) => e.code === 'CALLER_AUTH_NOT_CONFIGURED');
});

test('[任务9] 审批签名绑定参数、过期、TTL、独立审批人与防重放', async () => {
  const env = { MCP_BRAKE_APPROVER_ADDRESS: approver.address, MCP_BRAKE_APPROVAL_TTL_MS: '60000' };
  const now = Date.now();
  const base = {
    action: 'freeze',
    accountId: 'acc-1',
    contractAddress: '0x' + '12'.repeat(20),
    actor: 'emergency',
    sessionId: '',
  };
  const expiresAt = now + 30_000;
  const { approval } = await signApproval({ ...base, expiresAt });

  const ok = verifyBrakeApproval({ ...base, approval, env, now, forbiddenAddresses: [ownerAddr, emergencyAddr] });
  assert.equal(ok.ok, true);
  assert.equal(ok.approver, approver.address.toLowerCase());
  assert.ok(ok.message.startsWith(BRAKE_APPROVAL_DOMAIN));

  // 任一绑定字段变化 → 签名不匹配
  for (const changed of [
    { action: 'unfreeze' },
    { accountId: 'acc-2' },
    { contractAddress: '0x' + '34'.repeat(20) },
    { actor: 'owner' },
    { sessionId: SESSION_ID },
  ]) {
    assert.throws(
      () => verifyBrakeApproval({ ...base, ...changed, approval, env, now, forbiddenAddresses: [ownerAddr, emergencyAddr] }),
      (e) => e.code === 'APPROVAL_SIGNER_MISMATCH',
      `changed ${JSON.stringify(changed)} must invalidate approval`,
    );
  }

  // 过期 / TTL 过长
  const expiredApproval = { ...approval, expiresAt: now - 1 };
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval: expiredApproval, env, now }),
    (e) => e.code === 'APPROVAL_EXPIRED',
  );
  const tooLong = now + 120_000;
  const longSigned = await signApproval({ ...base, expiresAt: tooLong });
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval: longSigned.approval, env, now }),
    (e) => e.code === 'APPROVAL_TTL_TOO_LONG',
  );

  // 审批人必须独立于账户 owner/emergency
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval, env, now, forbiddenAddresses: [approver.address] }),
    (e) => e.code === 'APPROVER_IS_OPERATION_KEY',
  );

  // 错误签名者 / 非法签名 / 缺审批 / 配置缺失
  const otherSigner = ethers.Wallet.createRandom();
  const wrongSigned = await signApproval({ ...base, expiresAt, signer: otherSigner });
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval: wrongSigned.approval, env, now }),
    (e) => e.code === 'APPROVAL_SIGNER_MISMATCH',
  );
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval: { ...approval, signature: '0xdeadbeef' }, env, now }),
    (e) => e.code === 'APPROVAL_INVALID_SIGNATURE',
  );
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval: null, env, now }),
    (e) => e.code === 'APPROVAL_REQUIRED',
  );
  assert.throws(
    () => verifyBrakeApproval({ ...base, approval, env: {}, now }),
    (e) => e.code === 'BRAKE_APPROVAL_NOT_CONFIGURED',
  );

  // 重放防护：verify 不消费，consume 第一次成功、第二次拒绝
  const store = new Map();
  consumeBrakeApproval(approval.nonce, approval.expiresAt, store, now);
  assert.throws(
    () => consumeBrakeApproval(approval.nonce, approval.expiresAt, store, now),
    (e) => e.code === 'APPROVAL_REPLAYED',
  );
  // 过期 nonce 自动清理后可复用同一 nonce（旧审批 expiresAt 已过，不会通过 verify）
  consumeBrakeApproval('fresh-nonce-123', now + 1000, store, now + 2000);
  assert.equal(store.has('fresh-nonce-123'), true);

  // sessionId 规范化（无 0x / 大写 → 统一小写 0x）
  assert.equal(normalizeApprovalSessionId('AB'.repeat(32)), '0x' + 'ab'.repeat(32));
});

// ─── 工具处理器集成测试 ──────────────────────────────────────────────────

test('[任务9] freeze：缺/错 callerToken 与缺/错 approval 均广播前拒绝', async () => {
  const setup = await setupAccount();
  const baseArgs = { accountId: setup.accountId, emergencyKey: EMERGENCY_PK };

  const noToken = await callTool('smart_account_freeze', baseArgs);
  assert.equal(noToken.isError, true);
  assert.equal(noToken.code, 'CALLER_AUTH_REQUIRED');

  const badToken = await callTool('smart_account_freeze', { ...baseArgs, callerToken: 'wrong-token-000000' });
  assert.equal(badToken.isError, true);
  assert.equal(badToken.code, 'CALLER_AUTH_INVALID');

  const noApproval = await callTool('smart_account_freeze', { ...baseArgs, callerToken: CALLER_TOKEN });
  assert.equal(noApproval.isError, true);
  assert.equal(noApproval.code, 'APPROVAL_REQUIRED');

  // 用 revoke 动作签的审批来调用 freeze → 参数绑定不匹配
  const wrongAction = await signApproval({
    action: 'revoke_session',
    accountId: setup.accountId,
    contractAddress: setup.contractAddress,
    actor: 'emergency',
    sessionId: SESSION_ID,
  });
  const mismatched = await callTool('smart_account_freeze', {
    ...baseArgs, callerToken: CALLER_TOKEN, approval: wrongAction.approval,
  });
  assert.equal(mismatched.isError, true);
  assert.equal(mismatched.code, 'APPROVAL_SIGNER_MISMATCH');

  const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
  assert.equal(frozen, false, 'rejected calls must not broadcast');
});

test('[任务9] freeze：合法 callerToken + 独立审批成功，审计含 callerId/approvalNonce，重放被拒', async () => {
  const setup = await setupAccount();
  const { approval, nonce } = await signApproval({
    action: 'freeze',
    accountId: setup.accountId,
    contractAddress: setup.contractAddress,
    actor: 'emergency',
  });
  const out = await callTool('smart_account_freeze', {
    accountId: setup.accountId,
    emergencyKey: EMERGENCY_PK,
    callerToken: CALLER_TOKEN,
    approval,
  });
  assert.equal(out.success, true, JSON.stringify(out));
  assert.equal(out.frozen, true);
  assert.equal(out.callerId, CALLER_ID);
  assert.equal(out.approvalNonce, nonce);
  assert.match(out.txHash, /^0x[0-9a-f]{64}$/i);

  const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
  assert.equal(frozen, true);
  const done = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_freeze' && e.ok === true,
  );
  assert.ok(done, 'completion audit recorded');
  assert.equal(done.callerId, CALLER_ID);
  assert.equal(done.approvalNonce, nonce);
  assert.equal(done.txId, out.txHash);

  // 任务 12：审批 nonce 已持久化到 SQLite 共享存储（不是仅进程内存）
  const db = new DatabaseSync(process.env.MCP_BRAKE_NONCE_STORE_FILE);
  try {
    const row = db.prepare('SELECT nonce FROM brake_consumed_nonces WHERE nonce = ?').get(nonce);
    assert.ok(row, 'approval nonce must be persisted to configured nonce store');
  } finally {
    db.close();
  }

  // 同一审批重放：被拒且不产生第二次成功审计/广播
  const replay = await callTool('smart_account_freeze', {
    accountId: setup.accountId,
    emergencyKey: EMERGENCY_PK,
    callerToken: CALLER_TOKEN,
    approval,
  });
  assert.equal(replay.isError, true);
  assert.equal(replay.code, 'APPROVAL_REPLAYED');
  const successes = listAudit({ accountId: setup.accountId, limit: 100 }).filter(
    (e) => e.tool === 'smart_account_freeze' && e.ok === true,
  );
  assert.equal(successes.length, 1);
});

test('[任务9] revoke_session：审批绑定 sessionId/actor，错会话拒绝，合法审批成功', async () => {
  const setup = await setupAccount();

  // 为 SESSION_ID_2 签发的审批不能用于 SESSION_ID
  const wrongSession = await signApproval({
    action: 'revoke_session',
    accountId: setup.accountId,
    contractAddress: setup.contractAddress,
    actor: 'owner',
    sessionId: SESSION_ID_2,
  });
  const mismatch = await callTool('smart_account_revoke_session', {
    accountId: setup.accountId,
    sessionId: SESSION_ID,
    actor: 'owner',
    owner: OWNER_PK,
    callerToken: CALLER_TOKEN,
    approval: wrongSession.approval,
  });
  assert.equal(mismatch.isError, true);
  assert.equal(mismatch.code, 'APPROVAL_SIGNER_MISMATCH');

  // 为 owner 签发的审批不能用于 emergency actor
  const ownerApproval = await signApproval({
    action: 'revoke_session',
    accountId: setup.accountId,
    contractAddress: setup.contractAddress,
    actor: 'owner',
    sessionId: SESSION_ID,
  });
  const wrongActor = await callTool('smart_account_revoke_session', {
    accountId: setup.accountId,
    sessionId: SESSION_ID,
    actor: 'emergency',
    emergencyKey: EMERGENCY_PK,
    callerToken: CALLER_TOKEN,
    approval: ownerApproval.approval,
  });
  assert.equal(wrongActor.isError, true);
  assert.equal(wrongActor.code, 'APPROVAL_SIGNER_MISMATCH');

  const before = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(before.revoked, false);

  const { approval, nonce } = await signApproval({
    action: 'revoke_session',
    accountId: setup.accountId,
    contractAddress: setup.contractAddress,
    actor: 'owner',
    sessionId: SESSION_ID,
  });
  const out = await callTool('smart_account_revoke_session', {
    accountId: setup.accountId,
    sessionId: SESSION_ID,
    actor: 'owner',
    owner: OWNER_PK,
    callerToken: CALLER_TOKEN,
    approval,
  });
  assert.equal(out.success, true, JSON.stringify(out));
  assert.equal(out.sessionId, SESSION_ID);
  assert.equal(out.callerId, CALLER_ID);
  assert.equal(out.approvalNonce, nonce);

  const after = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(after.revoked, true);
  const done = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_revoke_session' && e.ok === true,
  );
  assert.ok(done);
  assert.equal(done.callerId, CALLER_ID);
  assert.equal(done.approvalNonce, nonce);
  assert.equal(done.authorizationId, SESSION_ID);
});

test('[任务9] 审批人配置为 owner/emergency 操作地址时 fail-closed 拒绝广播', async () => {
  const setup = await setupAccount();
  const savedApprover = process.env.MCP_BRAKE_APPROVER_ADDRESS;
  process.env.MCP_BRAKE_APPROVER_ADDRESS = ownerAddr;
  try {
    const ownerSigner = new ethers.Wallet(OWNER_PK);
    const { approval } = await signApproval({
      action: 'freeze',
      accountId: setup.accountId,
      contractAddress: setup.contractAddress,
      actor: 'emergency',
      signer: ownerSigner,
    });
    const out = await callTool('smart_account_freeze', {
      accountId: setup.accountId,
      emergencyKey: EMERGENCY_PK,
      callerToken: CALLER_TOKEN,
      approval,
    });
    assert.equal(out.isError, true);
    assert.equal(out.code, 'APPROVER_IS_OPERATION_KEY');
    const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
    assert.equal(frozen, false);
  } finally {
    process.env.MCP_BRAKE_APPROVER_ADDRESS = savedApprover;
  }
});

test('[任务10] pause/resume：认证+审批绑定 action/actor，pause 成功写审计，resume 冷却期透传', async () => {
  const setup = await setupAccount();
  const tools = await client.listTools();
  const names = tools.tools.map((t) => t.name);
  for (const expected of ['smart_account_pause', 'smart_account_resume', 'smart_account_emergency_reduce_limit']) {
    assert.ok(names.includes(expected), `missing tool ${expected}`);
  }

  // 缺审批：广播前拒绝
  const noApproval = await callTool('smart_account_pause', {
    accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN,
  });
  assert.equal(noApproval.isError, true);
  assert.equal(noApproval.code, 'APPROVAL_REQUIRED');
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), false);

  // 用 freeze 审批调用 pause：action 不匹配
  const freezeApproval = await signApproval({
    action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
  });
  const wrongAction = await callTool('smart_account_pause', {
    accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval: freezeApproval.approval,
  });
  assert.equal(wrongAction.isError, true);
  assert.equal(wrongAction.code, 'APPROVAL_SIGNER_MISMATCH');

  // 合法 pause 审批
  const pauseSigned = await signApproval({
    action: 'pause', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
  });
  const paused = await callTool('smart_account_pause', {
    accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval: pauseSigned.approval,
  });
  assert.equal(paused.success, true, JSON.stringify(paused));
  assert.equal(paused.paused, true);
  assert.equal(paused.callerId, CALLER_ID);
  assert.equal(paused.approvalNonce, pauseSigned.nonce);
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), true);
  const pauseAudit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_pause' && e.ok === true,
  );
  assert.ok(pauseAudit);
  assert.equal(pauseAudit.eventType, 'account.pause');
  assert.equal(pauseAudit.callerId, CALLER_ID);
  assert.equal(pauseAudit.approvalNonce, pauseSigned.nonce);

  // resume 审批必须是 actor=owner；用 emergency actor 签的审批拒绝
  const wrongActor = await signApproval({
    action: 'resume', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
  });
  const resumeWrong = await callTool('smart_account_resume', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: wrongActor.approval,
  });
  assert.equal(resumeWrong.isError, true);
  assert.equal(resumeWrong.code, 'APPROVAL_SIGNER_MISMATCH');

  // 合法 resume 审批：认证/审批通过，但合约因 RECOVERY_COOLDOWN 拒绝（证明未卡在鉴权层）
  const resumeSigned = await signApproval({
    action: 'resume', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'owner',
  });
  const early = await callTool('smart_account_resume', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: resumeSigned.approval,
  });
  assert.equal(early.isError, true, JSON.stringify(early));
  assert.equal(early.error, 'CooldownActive');
  assert.equal(early.code, undefined);
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), true);
  const resumeFailAudit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_resume' && e.ok === false,
  );
  assert.ok(resumeFailAudit);
  assert.equal(resumeFailAudit.callerId, CALLER_ID);
  assert.equal(resumeFailAudit.approvalNonce, resumeSigned.nonce);
  assert.equal(resumeFailAudit.errorName, 'CooldownActive');
});

test('[任务17] pause/resume 与 freeze/unfreeze 冷却结束后的成功路径（本地链时间推进集成）', async () => {
  const setup = await setupAccount();

  // ── pause → 冷却期内 resume 拒绝 → 推进 1h+ → resume 成功 ──
  const pauseSigned = await signApproval({
    action: 'pause', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
  });
  const paused = await callTool('smart_account_pause', {
    accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval: pauseSigned.approval,
  });
  assert.equal(paused.success, true, JSON.stringify(paused));
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), true);

  const earlyResume = await signApproval({
    action: 'resume', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'owner',
  });
  const early = await callTool('smart_account_resume', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: earlyResume.approval,
  });
  assert.equal(early.isError, true, JSON.stringify(early));
  assert.equal(early.error, 'CooldownActive');
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), true);

  await advanceChainTime(setup.chainUrl, 3601);
  const resumeSigned = await signApproval({
    action: 'resume', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'owner',
  });
  const resumed = await callTool('smart_account_resume', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: resumeSigned.approval,
  });
  assert.equal(resumed.success, true, JSON.stringify(resumed));
  assert.equal(resumed.paused, false);
  assert.equal(resumed.callerId, CALLER_ID);
  assert.equal(resumed.approvalNonce, resumeSigned.nonce);
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.paused()), false);
  const resumeOkAudit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_resume' && e.ok === true,
  );
  assert.ok(resumeOkAudit);
  assert.equal(resumeOkAudit.eventType, 'account.resume');
  assert.equal(resumeOkAudit.callerId, CALLER_ID);
  assert.equal(resumeOkAudit.approvalNonce, resumeSigned.nonce);
  assert.equal(resumeOkAudit.paused, false);

  // ── freeze → 冷却期内 unfreeze 拒绝 → 推进 1h+ → unfreeze 成功 ──
  const freezeSigned = await signApproval({
    action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
  });
  const frozen = await callTool('smart_account_freeze', {
    accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval: freezeSigned.approval,
  });
  assert.equal(frozen.success, true, JSON.stringify(frozen));
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), true);

  const earlyUnfreeze = await signApproval({
    action: 'unfreeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'owner',
  });
  const earlyUnfrozen = await callTool('smart_account_unfreeze', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: earlyUnfreeze.approval,
  });
  assert.equal(earlyUnfrozen.isError, true, JSON.stringify(earlyUnfrozen));
  assert.equal(earlyUnfrozen.error, 'CooldownActive');
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), true);

  await advanceChainTime(setup.chainUrl, 3601);
  const unfreezeSigned = await signApproval({
    action: 'unfreeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'owner',
  });
  const unfrozen = await callTool('smart_account_unfreeze', {
    accountId: setup.accountId, owner: OWNER_PK, callerToken: CALLER_TOKEN, approval: unfreezeSigned.approval,
  });
  assert.equal(unfrozen.success, true, JSON.stringify(unfrozen));
  assert.equal(unfrozen.frozen, false);
  assert.equal(unfrozen.callerId, CALLER_ID);
  assert.equal(unfrozen.approvalNonce, unfreezeSigned.nonce);
  assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);
  const unfreezeOkAudit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_unfreeze' && e.ok === true,
  );
  assert.ok(unfreezeOkAudit);
  assert.equal(unfreezeOkAudit.eventType, 'account.unfreeze');
  assert.equal(unfreezeOkAudit.callerId, CALLER_ID);
  assert.equal(unfreezeOkAudit.approvalNonce, unfreezeSigned.nonce);
  assert.equal(unfreezeOkAudit.frozen, false);
});

test('[任务10] emergency_reduce_limit：审批绑定 maxPerTx/maxDaily 与会话，reduce-only 仅降不升', async () => {
  const setup = await setupAccount();
  const base = {
    accountId: setup.accountId,
    sessionId: SESSION_ID,
    emergencyKey: EMERGENCY_PK,
    callerToken: CALLER_TOKEN,
  };

  // 参数规范化
  assert.deepEqual(normalizeBrakeReduceLimits({ maxPerTx: '050', maxDaily: 200 }), { maxPerTx: '50', maxDaily: '200' });
  assert.throws(() => normalizeBrakeReduceLimits({ maxPerTx: '-1', maxDaily: '1' }), (e) => e.code === 'APPROVAL_INVALID_LIMIT');
  assert.equal(
    brakeReduceLimitApprovalParams({ maxPerTx: '50', maxDaily: '200' }),
    '{"maxPerTx":"50","maxDaily":"200"}',
  );

  // 审批 maxPerTx=50 但调用 60：参数绑定不匹配，链上不变
  const wrongParamsSigned = await signApproval({
    action: 'emergency_reduce_limit', accountId: setup.accountId, contractAddress: setup.contractAddress,
    actor: 'emergency', sessionId: SESSION_ID,
    params: brakeReduceLimitApprovalParams({ maxPerTx: '50', maxDaily: '200' }),
  });
  const mismatch = await callTool('smart_account_emergency_reduce_limit', {
    ...base, maxPerTx: '60', maxDaily: '200', approval: wrongParamsSigned.approval,
  });
  assert.equal(mismatch.isError, true);
  assert.equal(mismatch.code, 'APPROVAL_SIGNER_MISMATCH');
  const before = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(before.maxPerTx, 100n);
  assert.equal(before.maxDaily, 500n);

  // 给 raise（200 > 100）签了合法审批：鉴权通过但合约 reduce-only 拒绝 SelfEscalationRejected
  const raiseSigned = await signApproval({
    action: 'emergency_reduce_limit', accountId: setup.accountId, contractAddress: setup.contractAddress,
    actor: 'emergency', sessionId: SESSION_ID,
    params: brakeReduceLimitApprovalParams({ maxPerTx: '200', maxDaily: '500' }),
  });
  const raise = await callTool('smart_account_emergency_reduce_limit', {
    ...base, maxPerTx: '200', maxDaily: '500', approval: raiseSigned.approval,
  });
  assert.equal(raise.isError, true, JSON.stringify(raise));
  assert.equal(raise.success, false);
  assert.match(String(raise.errorName ?? raise.error ?? ''), /SelfEscalationRejected/);
  const afterRaise = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(afterRaise.maxPerTx, 100n);
  assert.equal(afterRaise.maxDaily, 500n);

  // 合法降低 100/500 → 50/200
  const reduceSigned = await signApproval({
    action: 'emergency_reduce_limit', accountId: setup.accountId, contractAddress: setup.contractAddress,
    actor: 'emergency', sessionId: SESSION_ID,
    params: brakeReduceLimitApprovalParams({ maxPerTx: '50', maxDaily: '200' }),
  });
  const reduced = await callTool('smart_account_emergency_reduce_limit', {
    ...base, maxPerTx: '50', maxDaily: '200', approval: reduceSigned.approval,
  });
  assert.equal(reduced.success, true, JSON.stringify(reduced));
  assert.equal(reduced.maxPerTx, '50');
  assert.equal(reduced.maxDaily, '200');
  assert.equal(reduced.actor, 'emergency');
  assert.equal(reduced.callerId, CALLER_ID);
  assert.equal(reduced.approvalNonce, reduceSigned.nonce);
  const after = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(after.maxPerTx, 50n);
  assert.equal(after.maxDaily, 200n);
  const audit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_emergency_reduce_limit' && e.ok === true,
  );
  assert.ok(audit);
  assert.equal(audit.eventType, 'session.limit.reduce');
  assert.equal(audit.authorizationId, SESSION_ID);
  assert.equal(audit.callerId, CALLER_ID);
  assert.equal(audit.approvalNonce, reduceSigned.nonce);

  // 重放同一审批被拒
  const replay = await callTool('smart_account_emergency_reduce_limit', {
    ...base, maxPerTx: '50', maxDaily: '200', approval: reduceSigned.approval,
  });
  assert.equal(replay.isError, true);
  assert.equal(replay.code, 'APPROVAL_REPLAYED');
});

test('[任务12] SQLite 共享 nonce 存储：跨实例/重启持久化防重放、过期清理与 fail-closed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'brake-nonce-shared-'));
  const file = join(dir, 'shared-nonces.sqlite');
  const now = Date.now();
  const env = { MCP_BRAKE_NONCE_STORE_FILE: file };
  try {
    const first = await consumeBrakeApprovalNonce({
      nonce: 'shared-nonce-01', expiresAt: now + 60_000, now, env, memoryStore: new Map(),
    });
    assert.equal(first.ok, true);
    assert.equal(first.store, 'sqlite');

    // 全新的 memoryStore 仍拒绝：防重放依赖持久化 SQLite 而不是进程内存
    await assert.rejects(
      () => consumeBrakeApprovalNonce({
        nonce: 'shared-nonce-01', expiresAt: now + 60_000, now, env, memoryStore: new Map(),
      }),
      (e) => e.code === 'APPROVAL_REPLAYED',
    );

    const db = new DatabaseSync(file);
    try {
      const rows = db.prepare('SELECT nonce, expires_at FROM brake_consumed_nonces').all();
      assert.equal(rows.length, 1);
      assert.equal(rows[0].nonce, 'shared-nonce-01');
    } finally {
      db.close();
    }

    // 过期 nonce 在下次消费时清理：过期后同 nonce 可重新使用（旧审批本身已过期）
    await consumeBrakeApprovalNonce({ nonce: 'expire-nonce-01', expiresAt: now + 10, now, env });
    await consumeBrakeApprovalNonce({ nonce: 'later-nonce-01', expiresAt: now + 1000, now: now + 20, env });
    const reused = await consumeBrakeApprovalNonce({ nonce: 'expire-nonce-01', expiresAt: now + 1000, now: now + 20, env });
    assert.equal(reused.ok, true);

    // 存储路径不可用（目录）→ APPROVAL_STORE_UNAVAILABLE fail-closed
    await assert.rejects(
      () => consumeBrakeApprovalNonce({ nonce: 'fail-nonce-01', expiresAt: now + 1000, now, env: { MCP_BRAKE_NONCE_STORE_FILE: dir } }),
      (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE',
    );

    // 处理器路径同样 fail-closed：合法审批也因 nonce 存储不可用而广播前拒绝
    const setup = await setupAccount();
    const savedFile = process.env.MCP_BRAKE_NONCE_STORE_FILE;
    process.env.MCP_BRAKE_NONCE_STORE_FILE = dir;
    try {
      const { approval } = await signApproval({
        action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
      });
      const out = await callTool('smart_account_freeze', {
        accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval,
      });
      assert.equal(out.isError, true, JSON.stringify(out));
      assert.equal(out.code, 'APPROVAL_STORE_UNAVAILABLE');
      assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);
    } finally {
      process.env.MCP_BRAKE_NONCE_STORE_FILE = savedFile;
    }

    // 任务 13：Redis nonce 存储不可达时处理器路径同样在广播前 fail-closed
    const savedFileForRedis = process.env.MCP_BRAKE_NONCE_STORE_FILE;
    process.env.MCP_BRAKE_NONCE_STORE_FILE = '';
    process.env.MCP_BRAKE_NONCE_STORE_REDIS_URL = 'redis://127.0.0.1:1';
    try {
      const { approval } = await signApproval({
        action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
      });
      const out = await callTool('smart_account_freeze', {
        accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval,
      });
      assert.equal(out.isError, true, JSON.stringify(out));
      assert.equal(out.code, 'APPROVAL_STORE_UNAVAILABLE');
      assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);
    } finally {
      process.env.MCP_BRAKE_NONCE_STORE_FILE = savedFileForRedis;
      delete process.env.MCP_BRAKE_NONCE_STORE_REDIS_URL;
    }

    // 直接使用 sqlite 消费入口的必需错误映射
    assert.throws(
      () => consumeSqliteBrakeApprovalNonce('', 'n-1', now + 1000, now),
      (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE',
    );
  } finally {
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  }
});

test('[任务9] 生产严格启动 preflight：审计合法但缺刹车保护配置时 createServer 拒绝启动', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'brake-preflight-'));
  const artifact = join(dir, 'AuditAnchor.json');
  writeFileSync(artifact, JSON.stringify({ abi: [] }), 'utf8');
  const keys = [
    'AUDIT_PRODUCTION_STRICT', 'AUDIT_LOG_FILE', 'AUDIT_REQUIRE_DURABLE',
    'AUDIT_ANCHOR_INTERVAL_MS', 'AUDIT_ANCHOR_CONTRACT', 'AUDIT_ANCHOR_ARTIFACT',
    'MCP_BRAKE_APPROVER_ADDRESS', 'MCP_BRAKE_CALLER_TOKEN', 'MCP_BRAKE_NONCE_STORE_FILE',
    'MCP_BRAKE_NONCE_STORE_REDIS_URL',
  ];
  const backup = {};
  for (const k of keys) backup[k] = process.env[k];
  try {
    process.env.AUDIT_PRODUCTION_STRICT = '1';
    process.env.AUDIT_LOG_FILE = join(dir, 'audit.jsonl');
    process.env.AUDIT_REQUIRE_DURABLE = '1';
    process.env.AUDIT_ANCHOR_INTERVAL_MS = '60000';
    process.env.AUDIT_ANCHOR_CONTRACT = '0x' + 'ab'.repeat(20);
    process.env.AUDIT_ANCHOR_ARTIFACT = artifact;
    delete process.env.MCP_BRAKE_APPROVER_ADDRESS;
    delete process.env.MCP_BRAKE_CALLER_TOKEN;
    delete process.env.MCP_BRAKE_NONCE_STORE_FILE;
    delete process.env.MCP_BRAKE_NONCE_STORE_REDIS_URL;
    let caught;
    try {
      createServer();
    } catch (err) {
      caught = err;
    }
    assert.ok(caught, 'createServer must fail closed without brake protection config');
    assert.equal(caught.code, 'BRAKE_PROTECTION_CONFIG_INVALID');
    assert.ok(Array.isArray(caught.errors));
    assert.equal(caught.errors.length, 3);
    assert.ok(caught.errors.some((e) => /MCP_BRAKE_NONCE_STORE_FILE/.test(e)));

    // 只补 approver + token 但不配共享 nonce 存储 → 仍拒绝启动
    process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
    process.env.MCP_BRAKE_CALLER_TOKEN = CALLER_TOKEN;
    let caught2;
    try {
      createServer();
    } catch (err) {
      caught2 = err;
    }
    assert.ok(caught2);
    assert.equal(caught2.code, 'BRAKE_PROTECTION_CONFIG_INVALID');
    assert.equal(caught2.errors.length, 1);
    assert.match(caught2.errors[0], /MCP_BRAKE_NONCE_STORE_FILE/);
  } finally {
    for (const [k, v] of Object.entries(backup)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  }
});

test('[任务14] 默认 local 无保护配置仍须认证审批（fail-closed）；仅显式 opt-in 才回退 legacy 单控', async () => {
  const keys = [
    'MCP_BRAKE_APPROVER_ADDRESS', 'MCP_BRAKE_CALLER_TOKEN', 'MCP_BRAKE_NONCE_STORE_FILE',
    'MCP_BRAKE_NONCE_STORE_REDIS_URL', 'MCP_BRAKE_REQUIRE_APPROVAL', 'MCP_BRAKE_ALLOW_LEGACY_LOCAL',
    'NODE_ENV', 'AUDIT_PRODUCTION_STRICT',
  ];
  const saved = {};
  for (const k of keys) saved[k] = process.env[k];
  try {
    for (const k of keys) delete process.env[k];
    const setup = await setupAccount();
    // 默认（未设置任何刹车保护 env、未显式 opt-in）：必须认证审批，直接调用被拒绝
    const denied = await callTool('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK,
    });
    assert.equal(denied.isError, true, JSON.stringify(denied));
    assert.equal(denied.code, 'CALLER_AUTH_NOT_CONFIGURED');
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);

    // 显式 opt-in 后 local legacy 单控路径才可用（仅限本地开发降级）
    process.env.MCP_BRAKE_ALLOW_LEGACY_LOCAL = '1';
    const legacy = await callTool('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK,
    });
    assert.equal(legacy.success, true, JSON.stringify(legacy));
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), true);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    delete process.env.MCP_BRAKE_ALLOW_LEGACY_LOCAL;
    process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
    process.env.MCP_BRAKE_CALLER_TOKEN = CALLER_TOKEN;
    process.env.MCP_BRAKE_NONCE_STORE_FILE = NONCE_DB_FILE;
  }
});

test('[任务15] caller auth mode 配置校验：arg/transport 与非法值、transport preflight 不要求调用方 token', () => {
  assert.equal(resolveBrakeCallerAuthMode({}), 'arg');
  assert.equal(resolveBrakeCallerAuthMode({ MCP_BRAKE_CALLER_AUTH_MODE: ' transport ' }), 'transport');
  assert.equal(resolveBrakeCallerAuthMode({ MCP_BRAKE_CALLER_AUTH_MODE: 'ARG' }), 'arg');
  assert.throws(
    () => resolveBrakeCallerAuthMode({ MCP_BRAKE_CALLER_AUTH_MODE: 'header' }),
    (e) => e.code === 'BRAKE_PROTECTION_CONFIG_INVALID',
  );

  const transportEnv = {
    MCP_BRAKE_APPROVER_ADDRESS: approver.address,
    MCP_BRAKE_NONCE_STORE_FILE: NONCE_DB_FILE,
    MCP_BRAKE_CALLER_AUTH_MODE: 'transport',
  };
  assert.deepEqual(brakeProtectionConfigErrors(transportEnv), []);

  const invalid = brakeProtectionConfigErrors({
    ...transportEnv,
    MCP_BRAKE_CALLER_AUTH_MODE: 'bogus',
  });
  assert.equal(invalid.length, 1);
  assert.match(invalid[0], /MCP_BRAKE_CALLER_AUTH_MODE/);

  // 显式配置认证模式时 legacy 本地 opt-in 不生效
  assert.equal(isBrakeProtectionRequired({
    MCP_BRAKE_ALLOW_LEGACY_LOCAL: '1', MCP_BRAKE_CALLER_AUTH_MODE: 'arg',
  }, 'local'), true);
});

test('[任务15] transport 鉴权 provider：不接收工具参数 callerToken，未认证/缺 provider fail-closed，成功审计 callerId', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'brake-transport-auth-'));
  const keys = [
    'MCP_BRAKE_APPROVER_ADDRESS', 'MCP_BRAKE_CALLER_TOKEN', 'MCP_BRAKE_CALLER_AUTH_MODE',
    'MCP_BRAKE_NONCE_STORE_FILE', 'MCP_BRAKE_NONCE_STORE_REDIS_URL', 'MCP_BRAKE_ALLOW_LEGACY_LOCAL',
    'MCP_BRAKE_RATE_LIMIT_MAX', 'MCP_BRAKE_RATE_LIMIT_WINDOW_MS',
  ];
  const saved = {};
  for (const k of keys) saved[k] = process.env[k];
  let localServer;
  let localClient;
  try {
    process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
    delete process.env.MCP_BRAKE_CALLER_TOKEN;
    delete process.env.MCP_BRAKE_NONCE_STORE_REDIS_URL;
    delete process.env.MCP_BRAKE_ALLOW_LEGACY_LOCAL;
    process.env.MCP_BRAKE_NONCE_STORE_FILE = join(dir, 'nonces.sqlite');
    process.env.MCP_BRAKE_CALLER_AUTH_MODE = 'transport';

    // transport 模式未注入 provider → createServer 启动即 fail-closed
    assert.throws(
      () => createServer(),
      (e) => e.code === 'BRAKE_TRANSPORT_AUTH_MISSING',
    );

    let transportResult = { authenticated: false };
    __resetSmartAccountForTest();
    localServer = createServer({
      brakeCallerAuth: async ({ action }) => {
        if (action === 'freeze' && transportResult instanceof Error) throw transportResult;
        return transportResult;
      },
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await localServer.connect(st);
    localClient = new Client({ name: 'test-transport-auth', version: '1.0.0' }, { capabilities: {} });
    await localClient.connect(ct);
    const call = async (name, args = {}) => {
      const res = await localClient.callTool({ name, arguments: args });
      return { ...JSON.parse(res.content[0].text), isError: Boolean(res.isError) };
    };
    const { addressForPrivateKey } = await import('aegis-chain-eth');
    const setup = await call('smart_account_setup', {
      owner: OWNER_PK, emergencyKey: EMERGENCY_PK, sessionId: SESSION_ID,
      agentId: AGENT_ID, agentEvmAddress: addressForPrivateKey(AGENT_PK),
      issuedAt: ISSUED_AT, expiresAt: EXPIRES_AT, maxPerTx: '100', maxDaily: '500', ...WHITELIST,
    });
    assert.equal(setup.success, true, JSON.stringify(setup));

    // 未认证 provider → CALLER_AUTH_REQUIRED，广播前拒绝
    const { approval: a1 } = await signApproval({
      action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
    });
    const unauth = await call('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK, approval: a1,
    });
    assert.equal(unauth.isError, true, JSON.stringify(unauth));
    assert.equal(unauth.code, 'CALLER_AUTH_REQUIRED');
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);

    // transport 模式禁止在工具参数中传递 callerToken
    transportResult = { authenticated: true, callerId: 'mtls-caller-1' };
    const { approval: a2 } = await signApproval({
      action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
    });
    const argToken = await call('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK, callerToken: CALLER_TOKEN, approval: a2,
    });
    assert.equal(argToken.isError, true, JSON.stringify(argToken));
    assert.equal(argToken.code, 'CALLER_AUTH_TOKEN_NOT_ACCEPTED');
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);

    // provider 抛错 → fail-closed
    transportResult = new Error('mTLS handshake failed');
    const { approval: a3 } = await signApproval({
      action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
    });
    const providerErr = await call('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK, approval: a3,
    });
    assert.equal(providerErr.isError, true, JSON.stringify(providerErr));
    assert.equal(providerErr.code, 'CALLER_AUTH_INVALID');
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), false);

    // transport 已认证 → 无工具参数 token 也可审批+广播成功，审计记录 transport callerId
    transportResult = { authenticated: true, callerId: 'mtls-caller-1' };
    const { approval: a4, nonce: n4 } = await signApproval({
      action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
    });
    const ok = await call('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK, approval: a4,
    });
    assert.equal(ok.success, true, JSON.stringify(ok));
    assert.equal(ok.callerId, 'mtls-caller-1');
    assert.equal(ok.approvalNonce, n4);
    assert.equal(await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen()), true);
    const audit = listAudit({ accountId: setup.accountId, limit: 100 }).find(
      (e) => e.tool === 'smart_account_freeze' && e.ok === true,
    );
    assert.ok(audit);
    assert.equal(audit.callerId, 'mtls-caller-1');
    assert.equal(audit.approvalNonce, n4);

    // 任务 16：限流配置生效（handler 路径在审批校验前拒绝超额调用）
    process.env.MCP_BRAKE_RATE_LIMIT_MAX = '1';
    process.env.MCP_BRAKE_RATE_LIMIT_WINDOW_MS = '60000';
    const { approval: a5 } = await signApproval({
      action: 'freeze', accountId: setup.accountId, contractAddress: setup.contractAddress, actor: 'emergency',
    });
    const limited = await call('smart_account_freeze', {
      accountId: setup.accountId, emergencyKey: EMERGENCY_PK, approval: a5,
    });
    assert.equal(limited.isError, true, JSON.stringify(limited));
    assert.equal(limited.code, 'BRAKE_RATE_LIMITED');
  } finally {
    try { await localClient?.close(); } catch { /* ignore */ }
    try { await localServer?.close(); } catch { /* ignore */ }
    __resetSmartAccountForTest();
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    process.env.MCP_BRAKE_APPROVER_ADDRESS = approver.address;
    process.env.MCP_BRAKE_CALLER_TOKEN = CALLER_TOKEN;
    process.env.MCP_BRAKE_NONCE_STORE_FILE = NONCE_DB_FILE;
    delete process.env.MCP_BRAKE_CALLER_AUTH_MODE;
    delete process.env.MCP_BRAKE_RATE_LIMIT_MAX;
    delete process.env.MCP_BRAKE_RATE_LIMIT_WINDOW_MS;
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  }
});

test('[任务16] 审批限流与审批人/调用方密钥轮换（旧地址/旧 token 重叠期可用，移除后拒绝）', async () => {
  // 限流配置解析与固定窗口行为
  assert.deepEqual(resolveBrakeRateLimitConfig({}), { max: 20, windowMs: 60_000 });
  assert.deepEqual(
    resolveBrakeRateLimitConfig({ MCP_BRAKE_RATE_LIMIT_MAX: '2', MCP_BRAKE_RATE_LIMIT_WINDOW_MS: '1000' }),
    { max: 2, windowMs: 1000 },
  );
  assert.throws(
    () => resolveBrakeRateLimitConfig({ MCP_BRAKE_RATE_LIMIT_MAX: '0' }),
    (e) => e.code === 'BRAKE_PROTECTION_CONFIG_INVALID',
  );
  assert.throws(
    () => resolveBrakeRateLimitConfig({ MCP_BRAKE_RATE_LIMIT_WINDOW_MS: String(24 * 3600_000) }),
    (e) => e.code === 'BRAKE_PROTECTION_CONFIG_INVALID',
  );

  const store = new Map();
  const env = { MCP_BRAKE_RATE_LIMIT_MAX: '2', MCP_BRAKE_RATE_LIMIT_WINDOW_MS: '1000' };
  assert.equal(consumeBrakeRateLimit({ callerId: 'caller-a', env, store, now: 1000 }).ok, true);
  assert.equal(consumeBrakeRateLimit({ callerId: 'caller-a', env, store, now: 1100 }).ok, true);
  assert.throws(
    () => consumeBrakeRateLimit({ callerId: 'caller-a', env, store, now: 1200 }),
    (e) => e.code === 'BRAKE_RATE_LIMITED',
  );
  // 不同 caller 独立配额；窗口推进后重置
  assert.equal(consumeBrakeRateLimit({ callerId: 'caller-b', env, store, now: 1200 }).ok, true);
  assert.equal(consumeBrakeRateLimit({ callerId: 'caller-a', env, store, now: 2001 }).ok, true);

  // preflight 校验非法限流/轮换配置
  const base = {
    MCP_BRAKE_APPROVER_ADDRESS: approver.address,
    MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN,
    MCP_BRAKE_NONCE_STORE_FILE: NONCE_DB_FILE,
  };
  const badRateMax = brakeProtectionConfigErrors({ ...base, MCP_BRAKE_RATE_LIMIT_MAX: 'abc' });
  assert.equal(badRateMax.length, 1);
  assert.match(badRateMax[0], /MCP_BRAKE_RATE_LIMIT_MAX/);
  const badRateWindow = brakeProtectionConfigErrors({ ...base, MCP_BRAKE_RATE_LIMIT_WINDOW_MS: '-1' });
  assert.equal(badRateWindow.length, 1);
  assert.match(badRateWindow[0], /MCP_BRAKE_RATE_LIMIT_WINDOW_MS/);
  const badRotation = brakeProtectionConfigErrors({
    ...base,
    MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES: '0x1234',
    MCP_BRAKE_CALLER_TOKEN_PREVIOUS: 'short',
  });
  assert.equal(badRotation.length, 2);
  assert.ok(badRotation.some((e) => /MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES/.test(e)));
  assert.ok(badRotation.some((e) => /MCP_BRAKE_CALLER_TOKEN_PREVIOUS/.test(e)));

  // 调用方 token 轮换：旧 token 在配置期间可用，移除后拒绝
  const oldToken = 'previous-caller-token-123456';
  const rotationEnv = {
    MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN,
    MCP_BRAKE_CALLER_TOKEN_PREVIOUS: oldToken,
    MCP_BRAKE_CALLER_ID: CALLER_ID,
  };
  assert.deepEqual(verifyBrakeCallerToken(oldToken, rotationEnv), { callerId: CALLER_ID });
  assert.deepEqual(verifyBrakeCallerToken(CALLER_TOKEN, rotationEnv), { callerId: CALLER_ID });
  assert.throws(
    () => verifyBrakeCallerToken(oldToken, { MCP_BRAKE_CALLER_TOKEN: CALLER_TOKEN }),
    (e) => e.code === 'CALLER_AUTH_INVALID',
  );

  // 审批人密钥轮换：旧审批人在重叠期可签名，移除后拒绝；旧审批人不得是 owner/emergency
  const oldApprover = ethers.Wallet.createRandom();
  const now = Date.now();
  const makeApproval = async (signer) => {
    const nonce = `nonce-${crypto.randomUUID()}`;
    const expiresAt = now + 60_000;
    const message = buildBrakeApprovalMessage({
      action: 'freeze', accountId: 'acc-rotation', contractAddress: '0x' + 'cd'.repeat(20),
      actor: 'emergency', sessionId: '', nonce, expiresAt,
    });
    const signature = await signer.signMessage(message);
    return { nonce, expiresAt, signature };
  };
  const approvalEnv = {
    MCP_BRAKE_APPROVER_ADDRESS: approver.address,
    MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES: oldApprover.address,
  };
  const prevApproval = await makeApproval(oldApprover);
  const verifiedPrev = verifyBrakeApproval({
    approval: prevApproval, action: 'freeze', accountId: 'acc-rotation',
    contractAddress: '0x' + 'cd'.repeat(20), actor: 'emergency', env: approvalEnv, now,
    forbiddenAddresses: [ownerAddr, emergencyAddr],
  });
  assert.equal(verifiedPrev.approver, oldApprover.address.toLowerCase());
  assert.equal(verifiedPrev.nonce, prevApproval.nonce);

  // 移除旧审批人后旧签名被拒
  await assert.rejects(
    async () => verifyBrakeApproval({
      approval: prevApproval, action: 'freeze', accountId: 'acc-rotation',
      contractAddress: '0x' + 'cd'.repeat(20), actor: 'emergency',
      env: { MCP_BRAKE_APPROVER_ADDRESS: approver.address }, now,
      forbiddenAddresses: [ownerAddr, emergencyAddr],
    }),
    (e) => e.code === 'APPROVAL_SIGNER_MISMATCH',
  );

  // 旧审批人等于 owner 时 fail-closed 拒绝
  const ownerSigned = await makeApproval(new ethers.Wallet(OWNER_PK));
  await assert.rejects(
    async () => verifyBrakeApproval({
      approval: ownerSigned, action: 'freeze', accountId: 'acc-rotation',
      contractAddress: '0x' + 'cd'.repeat(20), actor: 'emergency',
      env: {
        MCP_BRAKE_APPROVER_ADDRESS: approver.address,
        MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES: ownerAddr,
      },
      now, forbiddenAddresses: [ownerAddr, emergencyAddr],
    }),
    (e) => e.code === 'APPROVER_IS_OPERATION_KEY',
  );
});
