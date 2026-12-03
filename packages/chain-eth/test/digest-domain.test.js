/**
 * v2 regression: the intent digest MUST be domain-separated (H-2).
 *
 * Before v2 `hashIntentDigest` took no domain, so the same intent produced the
 * same digest on every chain and for every account. v2 moves the digest to
 * EIP-712 typed data with
 * `domain = {name, version, chainId, verifyingContract}`, binding every
 * signature to one chain and one Smart Account.
 *
 * These started as RED tests (see V2Expectations.t.sol) and stay in CI.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { hashIntentDigest } from '../src/canonical.js';

const ACCOUNT_A = '0x1111111111111111111111111111111111111111';
const ACCOUNT_B = '0x2222222222222222222222222222222222222222';

const INTENT = {
  action: 'transfer',
  chain: 'ethereum',
  asset: 'USDC',
  amount: '100',
  recipient: '0x00000000000000000000000000000000000000b0',
  contract: '0x00000000000000000000000000000000000000c0',
  method: 'transfer',
  nonce: '1',
  agentId: 'agent-1',
  sessionIssuedAt: 1700000000000,
  sessionExpiresAt: 1700003600000,
  sessionId: '0xabababababababababababababababababababababababababababababababab',
};

const domain = (chainId, verifyingContract) => ({ chainId, verifyingContract });

test('v2: digest must differ across chain ids', () => {
  const base = hashIntentDigest(INTENT, domain(8453, ACCOUNT_A));
  const sepolia = hashIntentDigest(INTENT, domain(84532, ACCOUNT_A));
  assert.notStrictEqual(base, sepolia, 'cross-chain replay must be impossible');
});

test('v2: digest must differ across accounts', () => {
  const a = hashIntentDigest(INTENT, domain(8453, ACCOUNT_A));
  const b = hashIntentDigest(INTENT, domain(8453, ACCOUNT_B));
  assert.notStrictEqual(a, b, 'cross-account replay must be impossible');
});

test('v2: digest is stable for the same domain and payload', () => {
  const a = hashIntentDigest(INTENT, domain(8453, ACCOUNT_A));
  const b = hashIntentDigest(INTENT, domain(8453, ACCOUNT_A));
  assert.strictEqual(a, b);
});
