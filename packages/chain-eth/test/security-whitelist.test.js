/**
 * P1-3 安全测试：chain-eth SmartAccount whitelist 四种状态与 fail-closed。
 *   missing / undefined → deny-all
 *   []                  → deny-all
 *   ['*']               → explicit open
 *   ['value']           → allowlist
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSmartAccount } from '../src/smart-account.js';
import { CHAIN_SECURITY_MODEL } from '../src/index.js';
import { canonicalizeAssetIntent } from 'aegis-agent-sdk';
import { PQCWallet } from 'aegis-vault';

const OWNER = '0x0000000000000000000000000000000000000001';
const EMERGENCY = '0x0000000000000000000000000000000000000002';
const RECIPIENT = '0x00000000000000000000000000000000000000b0';
const CONTRACT = '0x00000000000000000000000000000000000000c0';

async function setup(whitelist) {
  const wallet = await PQCWallet.generate();
  const acct = createSmartAccount({
    owner: OWNER,
    emergencyKey: EMERGENCY,
    policy: { type: 'limit', maxPerTx: '100', maxDaily: '500' }
  });
  const now = Date.now();
  const session = { agentId: 'agent-1', issuedAt: now, expiresAt: now + 3_600_000 };
  const reg = acct.registerSession({
    by: OWNER,
    sessionId: 's1',
    agentId: session.agentId,
    agentPublicKey: wallet.publicKey,
    issuedAt: session.issuedAt,
    expiresAt: session.expiresAt,
    whitelist,
    maxPerTx: '100',
    maxDaily: '500'
  });
  assert.equal(reg.ok, true, reg.reason);
  session.__wallet = wallet;
  return { acct, session };
}

async function execute(acct, session, nonce = 1) {
  const intent = {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: '10',
    recipient: RECIPIENT,
    contract: CONTRACT,
    method: 'transfer',
    nonce
  };
  const canonical = canonicalizeAssetIntent(session, intent);
  const sig = await session.__wallet.sign(JSON.stringify(canonical));
  return acct.executeFromAgent({
    payload: canonical,
    signature: sig,
    claimedAmount: '10',
    sessionId: 's1',
    nonce
  });
}

const FULL_WILDCARD = {
  allowedChains: ['*'],
  allowedAssets: ['*'],
  allowedContracts: ['*'],
  allowedMethods: ['*'],
  allowedRecipients: ['*']
};

test('[P1-3] missing whitelist is fail-closed (deny-all), not unrestricted', async () => {
  const { acct, session } = await setup(undefined);
  const res = await execute(acct, session);
  assert.equal(res.ok, false);
  assert.match(res.reason, /not allowed by session whitelist/i);
});

test('[P1-3] empty whitelist arrays are deny-all', async () => {
  const { acct, session } = await setup({
    allowedChains: [],
    allowedAssets: [],
    allowedContracts: [],
    allowedMethods: [],
    allowedRecipients: []
  });
  const res = await execute(acct, session);
  assert.equal(res.ok, false);
  assert.match(res.reason, /not allowed by session whitelist/i);
});

test('[P1-3] explicit wildcard ["*"] is open and allows execution', async () => {
  const { acct, session } = await setup(FULL_WILDCARD);
  const res = await execute(acct, session);
  assert.equal(res.ok, true, res.reason);
});

test('[P1-3] explicit allowlist allows only listed values', async () => {
  const { acct, session } = await setup({
    allowedChains: ['ethereum'],
    allowedAssets: ['USDC'],
    allowedContracts: [CONTRACT],
    allowedMethods: ['transfer'],
    allowedRecipients: [RECIPIENT]
  });
  const res = await execute(acct, session);
  assert.equal(res.ok, true, res.reason);
});

test('[P1-4] EVM adapter explicitly reports on-chain hard enforcement', () => {
  assert.equal(CHAIN_SECURITY_MODEL.chain, 'eth');
  assert.equal(CHAIN_SECURITY_MODEL.enforcementLevel, 'on-chain-hard');
  assert.equal(CHAIN_SECURITY_MODEL.onChainHardLimits, true);
  assert.equal(CHAIN_SECURITY_MODEL.onChainWhitelist, true);
  assert.equal(CHAIN_SECURITY_MODEL.onChainReplayProtection, true);
});
