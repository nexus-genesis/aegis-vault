import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SIGNATURE_SCHEMES,
  isKnownSignatureScheme,
  getSignatureScheme,
  verifyWithScheme,
  defaultSignatureSchemeForCredential,
} from '../src/signature-schemes.js';
import { generateKeyPair, sign } from 'aegis-vault';
import {
  addressForPrivateKey,
  signSmartAccountIntent,
} from 'aegis-chain-eth';

const DOMAIN = { chainId: 8453, verifyingContract: '0x' + 'aa'.repeat(20) };
const RECIPIENT = '0x00000000000000000000000000000000000000b0';
const CONTRACT = '0x00000000000000000000000000000000000000c0';

test('registry exposes ecdsa-secp256k1 and ml-dsa-44', () => {
  assert.deepEqual(Object.keys(SIGNATURE_SCHEMES).sort(), ['ecdsa-secp256k1', 'ml-dsa-44']);
  assert.equal(isKnownSignatureScheme('ecdsa-secp256k1'), true);
  assert.equal(isKnownSignatureScheme('ml-dsa-44'), true);
  assert.equal(isKnownSignatureScheme('rsa-pkcs1'), false);
});

test('getSignatureScheme fails closed on an unknown scheme', () => {
  assert.throws(() => getSignatureScheme('not-a-scheme'), /UnknownSignatureScheme/);
  assert.throws(() => verifyWithScheme('not-a-scheme', {}), /UnknownSignatureScheme/);
});

test('defaultSignatureSchemeForCredential infers a single credential, rejects ambiguity', () => {
  assert.equal(defaultSignatureSchemeForCredential({ agentEvmAddress: '0xabc' }), 'ecdsa-secp256k1');
  assert.equal(defaultSignatureSchemeForCredential({ agentPublicKey: Buffer.from('aa', 'hex') }), 'ml-dsa-44');
  assert.equal(
    defaultSignatureSchemeForCredential({ agentEvmAddress: '0xabc', agentPublicKey: Buffer.from('aa', 'hex') }),
    null,
    'dual credentials have no safe implicit default'
  );
  assert.equal(defaultSignatureSchemeForCredential({}), null);
});

test('ecdsa-secp256k1 dispatch verifies an EIP-712 intent signature', () => {
  const session = {
    sessionId: '0x' + 'ab'.repeat(32),
    agentId: 'agent-evm',
    issuedAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  };
  const privateKey = '0x' + '11'.repeat(32);
  const address = addressForPrivateKey(privateKey);
  const { payload, signature } = signSmartAccountIntent({
    session,
    intent: {
      action: 'transfer', chain: 'ethereum', asset: 'USDC', amount: '10',
      recipient: RECIPIENT, contract: CONTRACT, method: 'transfer', nonce: 1,
    },
    privateKeyHex: privateKey,
    domain: DOMAIN,
  });
  assert.equal(
    verifyWithScheme('ecdsa-secp256k1', { payload, signature, agentEvmAddress: address, domain: DOMAIN }),
    true
  );
  // A different signer must not verify.
  assert.equal(
    verifyWithScheme('ecdsa-secp256k1', {
      payload, signature, agentEvmAddress: addressForPrivateKey('0x' + '22'.repeat(32)), domain: DOMAIN,
    }),
    false
  );
  // A tampered amount must not verify.
  assert.equal(
    verifyWithScheme('ecdsa-secp256k1', {
      payload: { ...payload, amount: '11' }, signature, agentEvmAddress: address, domain: DOMAIN,
    }),
    false
  );
});

test('ml-dsa-44 dispatch verifies a JSON payload signature (Buffer and hex)', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const message = JSON.stringify({ action: 'transfer', amount: '10' });
  const signature = await sign(message, privateKey);
  assert.equal(await verifyWithScheme('ml-dsa-44', { message, signature, agentPublicKey: publicKey }), true);
  assert.equal(
    await verifyWithScheme('ml-dsa-44', {
      message, signature: signature.toString('hex'), agentPublicKey: publicKey.toString('hex'),
    }),
    true
  );
  assert.equal(await verifyWithScheme('ml-dsa-44', { message: 'tampered', signature, agentPublicKey: publicKey }), false);
});
