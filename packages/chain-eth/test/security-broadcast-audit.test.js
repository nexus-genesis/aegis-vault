/**
 * P1-5 任务 3：ChainConnection 特权操作广播前审计闭环测试。
 *
 * 覆盖：
 *   - registerSession/revokeSession/pause/resume/freeze/unfreeze/emergencyReduceLimit
 *     均先写审计再广播，并带 eventType/accountId/sessionId/agentId；
 *   - 审计 sink 抛错或返回 ok:false 时拒绝广播（fail-closed）；
 *   - 未注入 audit 时保持旧行为（兼容现有测试/单机模式）；
 *   - createChainConnection 透传 audit 回调。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { ChainConnection, createChainConnection } from '../src/chain-connection.js';

const ADDRESS = '0x' + 'aa'.repeat(20);
const SESSION_ID = '0x' + 'ab'.repeat(32);

function makeStub({ onCall = () => {}, failMethod = null } = {}) {
  const tx = { hash: '0x' + '11'.repeat(32), wait: async () => ({ status: 1 }) };
  const call = (name) => async (...args) => {
    onCall(name, args);
    if (failMethod === name) throw new Error(`${name} reverted`);
    return tx;
  };
  const contract = {
    interface: { parseError: () => null },
    runner: {},
    connect() { return this; },
    registerSession: call('registerSession'),
    revokeSession: call('revokeSession'),
    pause: call('pause'),
    resume: call('resume'),
    freeze: call('freeze'),
    unfreeze: call('unfreeze'),
    emergencyReduceLimit: call('emergencyReduceLimit'),
  };
  return { contract, tx };
}

const REGISTER_ARGS = {
  sessionId: SESSION_ID,
  agentId: 'agent-chain',
  agentEvmAddress: '0x' + 'cc'.repeat(20),
  issuedAt: 1_700_000_000_000,
  expiresAt: 1_700_003_600_000,
  maxPerTx: '100',
  maxDaily: '500',
  whitelist: {},
};

function ops(conn) {
  return [
    ['registerSession', 'session.register', () => conn.registerSession(REGISTER_ARGS), true],
    ['revokeSession', 'session.revoke', () => conn.revokeSession({ sessionId: SESSION_ID }), true],
    ['pause', 'account.pause', () => conn.pause({}), false],
    ['resume', 'account.resume', () => conn.resume({}), false],
    ['freeze', 'account.freeze', () => conn.freeze({}), false],
    ['unfreeze', 'account.unfreeze', () => conn.unfreeze({}), false],
    ['emergencyReduceLimit', 'session.limit.reduce', () => conn.emergencyReduceLimit({ sessionId: SESSION_ID, maxPerTx: 10, maxDaily: 20 }), true],
  ];
}

test('[P1-5/任务3] 所有特权操作先写审计再广播，事件字段完整', async () => {
  for (const [name, eventType, invoke, hasSession] of ops(null).map(([n, et, _i, hs]) => [n, et, null, hs])) {
    // 逐个构造独立连接，确保顺序断言独立。
    const order = [];
    const audits = [];
    const { contract } = makeStub({ onCall: (m) => order.push(`call:${m}`) });
    const conn = new ChainConnection({
      contract,
      address: ADDRESS,
      audit: async (evt) => {
        audits.push(evt);
        order.push(`audit:${evt.eventType}`);
        return { ok: true };
      },
    });
    const entry = ops(conn).find(([n]) => n === name);
    const res = await entry[2]();
    assert.equal(res.ok, true, `${name}: ${JSON.stringify(res)}`);
    assert.equal(audits.length, 1, `${name} should emit exactly one audit event`);
    assert.equal(audits[0].eventType, eventType);
    assert.equal(audits[0].op, name);
    assert.equal(audits[0].tool, 'chain_connection');
    assert.equal(audits[0].accountId, ADDRESS);
    assert.equal(audits[0].txId, null);
    if (hasSession) assert.equal(audits[0].sessionId, SESSION_ID);
    assert.equal(audits[0].authorizationId, hasSession ? SESSION_ID : null);
    assert.deepEqual(order, [`audit:${eventType}`, `call:${name}`], `${name} must audit BEFORE broadcast`);
  }
});

test('[P1-5/任务3] 审计 sink 抛错时拒绝广播（fail-closed）', async () => {
  for (const [name, eventType, , hasSession] of ops(null)) {
    const calls = [];
    const { contract } = makeStub({ onCall: (m) => calls.push(m) });
    const conn = new ChainConnection({
      contract,
      address: ADDRESS,
      audit: async () => { throw new Error('audit sink offline'); },
    });
    const entry = ops(conn).find(([n]) => n === name);
    const res = await entry[2]();
    assert.equal(res.ok, false, `${name} must fail closed`);
    assert.equal(res.code, 'AUDIT_WRITE_FAILED');
    assert.equal(res.errorName, 'AuditWriteFailed');
    assert.match(res.reason, /broadcast refused/);
    if (hasSession) assert.equal(res.sessionId, SESSION_ID);
    assert.deepEqual(calls, [], `${name} must NOT reach contract broadcast when audit fails`);
  }
});

test('[P1-5/任务3] 审计 sink 返回 ok:false 同样拒绝广播', async () => {
  const calls = [];
  const { contract } = makeStub({ onCall: (m) => calls.push(m) });
  const conn = new ChainConnection({
    contract,
    address: ADDRESS,
    audit: async () => ({ ok: false, reason: 'audit disk full' }),
  });
  const res = await conn.revokeSession({ sessionId: SESSION_ID });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'AUDIT_WRITE_FAILED');
  assert.match(res.reason, /audit disk full/);
  assert.deepEqual(calls, []);
});

test('[P1-5/任务3] 未注入 audit 保持旧行为；createChainConnection 透传 audit', async () => {
  const { contract } = makeStub();
  const conn = new ChainConnection({ contract, address: ADDRESS });
  const res = await conn.revokeSession({ sessionId: SESSION_ID });
  assert.equal(res.ok, true);

  const audit = async () => ({ ok: true });
  const attached = createChainConnection({
    provider: 'http://127.0.0.1:1',
    address: ADDRESS,
    abi: [],
    audit,
  });
  assert.equal(attached.audit, audit);
  assert.ok(ethers); // 保持依赖显式（与其余 chain-eth 测试同栈）
});
