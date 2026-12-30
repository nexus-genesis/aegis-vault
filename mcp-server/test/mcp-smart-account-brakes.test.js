/**
 * P1-5 任务 6 — MCP 刹车工具入口测试
 *
 * 覆盖：
 *   - smart_account_revoke_session / smart_account_freeze / smart_account_unfreeze 已注册；
 *   - emergency/owner 角色签名者必须匹配账户登记地址（错误角色 key fail-closed，无广播）；
 *   - freeze 成功后链上 frozen=true，审计含完成事件与 txId；unfreeze 冷却期返回 CooldownActive；
 *   - revoke_session owner/emergency 均可链上撤销并写审计；
 *   - 审计不可用（AUDIT_REQUIRE_DURABLE=1 且无 AUDIT_LOG_FILE）时广播前 fail-closed；
 *   - serializeEntry 持久化 revoked 元数据。
 */
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ethers } from 'ethers';
import { createServer, __resetSmartAccountForTest } from '../src/server.js';
import { listAudit } from '../src/audit-log.js';
import { serializeEntry } from '../src/chain-state-store.js';

process.env.CHAIN_ALLOW_LOCAL = '1';
// 任务 14：这三类刹车工具入口/角色签名/审计测试聚焦工具本体，显式选择 local legacy
// 单控模式（默认已强制 callerToken + 二次审批，认证/审批测试见 mcp-brake-approval.test.js）。
process.env.MCP_BRAKE_ALLOW_LEGACY_LOCAL = '1';

const OWNER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'; // anvil #0
const EMERGENCY_PK = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d'; // anvil #1
const SESSION_ID = '0x' + 'ab'.repeat(32);
const AGENT_ID = 'brake-test-agent';
const AGENT_PK = '0x' + '11'.repeat(32);
const ISSUED_AT = Date.now() - 1000;
const EXPIRES_AT = Date.now() + 3600_000;

const WHITELIST = {
  allowedChains: ['ethereum'],
  allowedAssets: ['USDC'],
  allowedContracts: ['0x00000000000000000000000000000000000000a0'],
  allowedMethods: ['transfer'],
  allowedRecipients: ['0x00000000000000000000000000000000000000b0'],
};

const SESSION_ABI = [
  'function frozen() view returns (bool)',
  'function sessions(bytes32) view returns (bytes32 id, string agentId, address agentEvmAddress, uint256 issuedAt, uint256 expiresAt, uint256 maxPerTx, uint256 maxDaily, bool revoked)',
];

let server;
let client;
let clientTransport;
let serverTransport;

before(async () => {
  __resetSmartAccountForTest();
  server = createServer();
  [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  client = new Client({ name: 'test-brakes', version: '1.0.0' }, { capabilities: {} });
  await client.connect(clientTransport);
});

beforeEach(() => {
  __resetSmartAccountForTest();
});

after(async () => {
  await client.close();
  await server.close();
  __resetSmartAccountForTest();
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
    const contract = new ethers.Contract(contractAddress, SESSION_ABI, provider);
    return await fn(contract);
  } finally {
    try { provider.destroy(); } catch { /* ignore */ }
  }
}

test('registers brake tools (revoke_session / freeze / unfreeze)', async () => {
  const tools = await client.listTools();
  const names = tools.tools.map((t) => t.name);
  for (const expected of ['smart_account_revoke_session', 'smart_account_freeze', 'smart_account_unfreeze']) {
    assert.ok(names.includes(expected), `missing tool ${expected}`);
  }
});

test('freeze rejects a wrong-role signer before broadcast (fail-closed)', async () => {
  const setup = await setupAccount();
  const out = await callTool('smart_account_freeze', { emergencyKey: OWNER_PK });
  assert.equal(out.isError, true);
  assert.equal(out.code, 'SIGNER_ROLE_MISMATCH');
  const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
  assert.equal(frozen, false, 'wrong-role call must not broadcast');
});

test('freeze uses emergency key, writes audit, and owner unfreeze hits on-chain cooldown', async () => {
  const setup = await setupAccount();
  const out = await callTool('smart_account_freeze', { emergencyKey: EMERGENCY_PK });
  assert.equal(out.success, true, JSON.stringify(out));
  assert.equal(out.frozen, true);
  assert.match(out.txHash, /^0x[0-9a-f]{64}$/i);

  const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
  assert.equal(frozen, true);
  const done = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_freeze' && e.ok === true,
  );
  assert.ok(done, 'completion audit entry recorded');
  assert.equal(done.txId, out.txHash);
  assert.equal(done.eventType, 'account.freeze');

  // owner 尝试立刻解冻：合约强制执行 RECOVERY_COOLDOWN（1h），工具必须透传 CooldownActive。
  const early = await callTool('smart_account_unfreeze', { owner: OWNER_PK });
  assert.equal(early.isError, true);
  assert.equal(early.success, false);
  assert.equal(early.error, 'CooldownActive', JSON.stringify(early));
  const stillFrozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
  assert.equal(stillFrozen, true);

  // 错误角色的 owner key 也必须在广播前被拒。
  const wrong = await callTool('smart_account_unfreeze', { owner: EMERGENCY_PK });
  assert.equal(wrong.isError, true);
  assert.equal(wrong.code, 'SIGNER_ROLE_MISMATCH');
});

test('revoke_session by owner revokes on-chain and records completion audit', async () => {
  const setup = await setupAccount();
  const out = await callTool('smart_account_revoke_session', { sessionId: SESSION_ID, owner: OWNER_PK });
  assert.equal(out.success, true, JSON.stringify(out));
  assert.equal(out.sessionId, SESSION_ID);
  assert.match(out.txHash, /^0x[0-9a-f]{64}$/i);

  const session = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(session.revoked, true, 'session.revoked must be true on-chain');
  const done = listAudit({ accountId: setup.accountId, limit: 100 }).find(
    (e) => e.tool === 'smart_account_revoke_session' && e.ok === true,
  );
  assert.ok(done, 'completion audit entry recorded');
  assert.equal(done.eventType, 'session.revoke');
  assert.equal(done.authorizationId, SESSION_ID);
  assert.equal(done.txId, out.txHash);
});

test('revoke_session accepts the emergency role (INV-006 brake)', async () => {
  const setup = await setupAccount();
  const out = await callTool('smart_account_revoke_session', {
    sessionId: SESSION_ID,
    actor: 'emergency',
    emergencyKey: EMERGENCY_PK,
  });
  assert.equal(out.success, true, JSON.stringify(out));
  assert.equal(out.actor, 'emergency');
  const session = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.sessions(SESSION_ID));
  assert.equal(session.revoked, true);
});

test('audit unavailability blocks freeze before broadcast (fail-closed)', async () => {
  const setup = await setupAccount();
  const saved = { durable: process.env.AUDIT_REQUIRE_DURABLE, file: process.env.AUDIT_LOG_FILE };
  delete process.env.AUDIT_LOG_FILE;
  process.env.AUDIT_REQUIRE_DURABLE = '1';
  try {
    const out = await callTool('smart_account_freeze', { emergencyKey: EMERGENCY_PK });
    assert.equal(out.isError, true);
    assert.equal(out.success, false);
    assert.equal(out.error, 'AUDIT_FILE_REQUIRED');
    const frozen = await readChain(setup.chainUrl, setup.contractAddress, (c) => c.frozen());
    assert.equal(frozen, false, 'no broadcast when audit preflight fails');
  } finally {
    if (saved.durable === undefined) delete process.env.AUDIT_REQUIRE_DURABLE;
    else process.env.AUDIT_REQUIRE_DURABLE = saved.durable;
    if (saved.file === undefined) delete process.env.AUDIT_LOG_FILE;
    else process.env.AUDIT_LOG_FILE = saved.file;
  }
});

test('serializeEntry persists revoked metadata for restart/audit visibility', () => {
  const entry = {
    accountId: 'acc-1',
    contractAddress: '0xc1',
    owner: '0xo1',
    emergencyKey: '0xe1',
    currentSessionId: 's1',
    txHashes: ['0xtx'],
    sessions: new Map([['s1', {
      sessionId: 's1', agentId: 'a1', agentEvmAddress: '0xagent',
      issuedAt: 1, expiresAt: 2, maxPerTx: '100', maxDaily: '500',
      whitelist: { allowedChains: [], allowedAssets: [], allowedContracts: [], allowedMethods: [], allowedRecipients: [] },
      revoked: true, revokedAt: 123, revokedBy: '0xowner', revokeTxHash: '0xrevoke',
    }]]),
  };
  const s = serializeEntry(entry);
  assert.equal(s.sessions[0].revoked, true);
  assert.equal(s.sessions[0].revokedAt, 123);
  assert.equal(s.sessions[0].revokedBy, '0xowner');
  assert.equal(s.sessions[0].revokeTxHash, '0xrevoke');
});
