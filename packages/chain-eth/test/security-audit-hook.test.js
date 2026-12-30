/**
 * security-audit-hook.test.js — P1-5：关键授权/撤销/冻结事件审计钩子
 *
 * 验证 SmartAccount 在授权（registerSession）、撤销会话、冻结/解冻、暂停/恢复
 * 执行前调用注入的 audit 回调；回调抛错时操作不生效（fail-closed，避免无审计
 * 的权限变更）。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSmartAccount } from '../src/smart-account.js';

const OWNER = '0x0000000000000000000000000000000000000001';
const EMERGENCY = '0x0000000000000000000000000000000000000002';
const AGENT_EVM = '0x' + '11'.repeat(20);

const WHITELIST = {
  allowedChains: ['ethereum'],
  allowedAssets: ['USDC'],
  allowedContracts: ['0x00000000000000000000000000000000000000a0'],
  allowedMethods: ['transfer'],
  allowedRecipients: ['0x00000000000000000000000000000000000000b0'],
};

function makeAccount(audit) {
  return createSmartAccount({
    owner: OWNER,
    emergencyKey: EMERGENCY,
    policy: { type: 'limit', maxPerTx: '100', maxDaily: '500' },
    ...(audit ? { audit } : {}),
  });
}

function register(acct) {
  const now = Date.now();
  return acct.registerSession({
    by: OWNER,
    sessionId: 's1',
    agentId: 'agent-1',
    agentEvmAddress: AGENT_EVM,
    issuedAt: now,
    expiresAt: now + 60 * 60 * 1000,
    whitelist: WHITELIST,
    maxPerTx: '100',
    maxDaily: '500',
  });
}

test('P1-5 授权/撤销/冻结/暂停事件均写入审计，字段含 agentId/authorizationId/txId', () => {
  const events = [];
  const acct = makeAccount((e) => events.push(e));
  assert.equal(register(acct).ok, true);
  assert.equal(acct.revokeSession({ by: OWNER, sessionId: 's1' }).ok, true);
  assert.equal(acct.freeze({ by: EMERGENCY }).ok, true);
  assert.equal(acct.unfreeze({ by: OWNER, now: Date.now() + 2 * 60 * 60 * 1000 }).ok, true);
  assert.equal(acct.pause({ by: EMERGENCY }).ok, true);
  assert.equal(acct.resume({ by: OWNER, now: Date.now() + 2 * 60 * 60 * 1000 }).ok, true);

  assert.deepEqual(events.map((e) => e.tool), [
    'session_register', 'session_revoke', 'account_freeze',
    'account_unfreeze', 'session_pause', 'session_resume',
  ]);
  assert.deepEqual(events.map((e) => e.eventType), [
    'authorization.grant', 'authorization.revoke', 'account.freeze',
    'account.unfreeze', 'account.pause', 'account.resume',
  ]);
  assert.equal(events[0].agentId, 'agent-1');
  assert.equal(events[0].authorizationId, 's1');
  assert.equal(events[0].txId, null);
  assert.equal(events[1].authorizationId, 's1');
  assert.equal(events[1].agentId, 'agent-1');
  assert.equal(events[2].accountId, acct.accountId);
  for (const e of events) assert.equal(e.ok, true);
});

test('P1-5 审计钩子失败 → 撤销/冻结不生效（fail-closed）', () => {
  let auditDown = false;
  const acct = makeAccount(() => {
    if (auditDown) throw new Error('audit sink down');
  });
  assert.equal(register(acct).ok, true);

  auditDown = true;
  assert.throws(() => acct.revokeSession({ by: OWNER, sessionId: 's1' }), /audit sink down/);
  assert.equal(acct.sessions.get('s1').status, 'active', 'revoke must not apply without audit');
  assert.throws(() => acct.freeze({ by: EMERGENCY }), /audit sink down/);
  assert.equal(acct.frozen, false, 'freeze must not apply without audit');
  assert.throws(() => acct.pause({ by: EMERGENCY }), /audit sink down/);
  assert.equal(acct.paused, false, 'pause must not apply without audit');
});
