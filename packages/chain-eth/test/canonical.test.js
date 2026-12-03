/**
 * aegis-chain-eth — canonical intent schema tests (Sprint 2)
 *
 * Pins the cross-language protocol shared with contracts/solidity/src/
 * SmartAccount.sol:
 *   - hashIntentDigest  ≡ SmartAccount._hashIntent  (EIP-712 typed data:
 *                         "\x19\x01" || domainSeparator || structHash)
 *   - signIntentDigest  ≡ plain secp256k1 (r||s||v) over the digest — low-S,
 *                         no extra EIP-191 prefix, matching SmartAccount._recover
 *   - verifyIntentDigest≡ SmartAccount._recover + address comparison
 *
 * GOLDEN_* constants are the exact fixture baked into the Foundry suite
 * (contracts/solidity/test/SmartAccount.t.sol) so both sides pin the same
 * bytes — the cross-language golden vector.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  hashIntentDigest,
  hashIntentStruct,
  domainSeparator,
  signIntentDigest,
  verifyIntentDigest,
  addressForPrivateKey,
  signSmartAccountIntent,
  verifySmartAccountIntent,
} from '../src/canonical.js';
import { canonicalizeAssetIntent } from 'aegis-agent-sdk';

// ─── Golden fixture (fixed, non-random — mirrors SmartAccount.t.sol) ─────
const FIXED_PRIVKEY = '0x' + '11'.repeat(32);
const GOLDEN_ADDR = '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A';
// EIP-712 domain fixed so the digest is independent of deployment address.
const GOLDEN_DOMAIN = { chainId: 8453, verifyingContract: '0x1111111111111111111111111111111111111111' };
const GOLDEN_STRUCT_HASH = '0x2ee88997e31b69ba388ab0b7fd949ae476cb77363e4b4e214b89a1a09cc0733e';
const GOLDEN_DOMAIN_SEPARATOR = '0x396ed31a9600946316afd59c5db7f6629fef8d7f1392d7949f3be284442b711c';
const GOLDEN_DIGEST = '0xeaa9becdbd20783459f6c5731cdeb912d5fc063b7ec75a567cfdfd56f538cf65';
const GOLDEN_SIG = '0x42263e442479292eabeebdfe788be54764ab809a971a1bae3c2c5202cbdeed79006e52ef8c4f0399908e49bdb6f7daaf41fb53930d8f867592050bd7115851301b';

function goldenCanonical() {
  return {
    type: 'agent_asset_intent',
    sessionId: '0x' + 'ab'.repeat(32),
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: '100',
    recipient: '0x00000000000000000000000000000000000000b0',
    contract: '0x00000000000000000000000000000000000000c0',
    method: 'transfer',
    nonce: '1',
    agentId: 'agent-1',
    sessionIssuedAt: '1700000000000',
    sessionExpiresAt: '1700003600000',
  };
}

// ─── Digest (cross-language with Solidity _hashIntent) ───────────────────

test('hashIntentStruct / domainSeparator / digest match the Solidity golden values', () => {
  assert.equal(hashIntentStruct(goldenCanonical()), GOLDEN_STRUCT_HASH);
  assert.equal(domainSeparator(GOLDEN_DOMAIN), GOLDEN_DOMAIN_SEPARATOR);
  assert.equal(hashIntentDigest(goldenCanonical(), GOLDEN_DOMAIN), GOLDEN_DIGEST);
});

test('hashIntentDigest requires an EIP-712 domain (no v1 fallback)', () => {
  assert.throws(() => hashIntentDigest(goldenCanonical()), /EIP-712 domain/);
  assert.throws(() => hashIntentDigest(goldenCanonical(), { verifyingContract: GOLDEN_DOMAIN.verifyingContract }), /chainId/);
  assert.throws(() => hashIntentDigest(goldenCanonical(), { chainId: 8453 }), /verifyingContract/);
});

test('hashIntentDigest binds the digest to chain and verifying account', () => {
  const c = goldenCanonical();
  const base = hashIntentDigest(c, GOLDEN_DOMAIN);
  assert.notEqual(
    hashIntentDigest(c, { ...GOLDEN_DOMAIN, chainId: 84532 }),
    base,
    'cross-chain replay must be impossible'
  );
  assert.notEqual(
    hashIntentDigest(c, { ...GOLDEN_DOMAIN, verifyingContract: '0x2222222222222222222222222222222222222222' }),
    base,
    'cross-account replay must be impossible'
  );
});

test('hashIntentDigest is independent of object key order (fixed schema)', () => {
  const a = goldenCanonical();
  const b = {
    sessionExpiresAt: a.sessionExpiresAt,
    sessionId: a.sessionId,
    method: a.method,
    amount: a.amount,
    contract: a.contract,
    nonce: a.nonce,
    action: a.action,
    sessionIssuedAt: a.sessionIssuedAt,
    recipient: a.recipient,
    agentId: a.agentId,
    asset: a.asset,
    chain: a.chain,
    type: a.type,
  };
  assert.equal(hashIntentDigest(b, GOLDEN_DOMAIN), hashIntentDigest(a, GOLDEN_DOMAIN));
});

test('hashIntentDigest is fail-closed on missing amount / nonce / sessionId', () => {
  const c = goldenCanonical();
  assert.throws(() => hashIntentDigest({ ...c, amount: undefined }, GOLDEN_DOMAIN), /amount/);
  assert.throws(() => hashIntentDigest({ ...c, nonce: undefined }, GOLDEN_DOMAIN), /nonce/);
  assert.throws(() => hashIntentDigest({ ...c, sessionId: undefined }, GOLDEN_DOMAIN), /sessionId/);
  assert.throws(() => hashIntentDigest({ ...c, sessionId: 'not-32-bytes' }, GOLDEN_DOMAIN), /sessionId/);
  assert.throws(() => hashIntentDigest(null, GOLDEN_DOMAIN), /canonical intent/);
  assert.throws(() => hashIntentDigest([], GOLDEN_DOMAIN), /canonical intent/);
});

test('hashIntentDigest is fail-closed on missing/empty string fields (no collapsed preimages)', () => {
  const c = goldenCanonical();
  // undefined / null / '' must all be rejected, not silently coerced to the
  // hash of '' — otherwise two different intents collapse to one digest.
  for (const f of ['action', 'chain', 'asset', 'recipient', 'contract', 'method', 'agentId']) {
    assert.throws(() => hashIntentDigest({ ...c, [f]: undefined }, GOLDEN_DOMAIN), new RegExp(f));
    assert.throws(() => hashIntentDigest({ ...c, [f]: null }, GOLDEN_DOMAIN), new RegExp(f));
    assert.throws(() => hashIntentDigest({ ...c, [f]: ' ' }, GOLDEN_DOMAIN), new RegExp(f));
  }
  // timestamps are part of the signed digest and must be present
  assert.throws(() => hashIntentDigest({ ...c, sessionIssuedAt: undefined }, GOLDEN_DOMAIN), /sessionIssuedAt/);
  assert.throws(() => hashIntentDigest({ ...c, sessionExpiresAt: undefined }, GOLDEN_DOMAIN), /sessionExpiresAt/);
  // a fully-populated payload still hashes (no false positive)
  assert.equal(typeof hashIntentDigest(c, GOLDEN_DOMAIN), 'string');
});

// ─── Signature (cross-language with SmartAccount._recover) ───────────────

test('addressForPrivateKey derives the golden EVM address (cast-verified)', () => {
  assert.equal(addressForPrivateKey(FIXED_PRIVKEY).toLowerCase(), GOLDEN_ADDR.toLowerCase());
});

test('GOLDEN_SIG verifies against the golden digest + address (ecrecover mirror)', () => {
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, GOLDEN_SIG), true);
  // wrong address → false
  assert.equal(
    verifyIntentDigest('0x0000000000000000000000000000000000000001', GOLDEN_DIGEST, GOLDEN_SIG),
    false
  );
  // wrong digest → false
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, '0x' + '00'.repeat(32), GOLDEN_SIG), false);
});

test('signIntentDigest round-trips through verifyIntentDigest', () => {
  const sig = signIntentDigest(GOLDEN_DIGEST, FIXED_PRIVKEY);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, sig), true);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, '0x' + 'ff'.repeat(32), sig), false);
});

test('signIntentDigest is deterministic (RFC 6979) and low-S', () => {
  const sig1 = signIntentDigest(GOLDEN_DIGEST, FIXED_PRIVKEY);
  const sig2 = signIntentDigest(GOLDEN_DIGEST, FIXED_PRIVKEY);
  assert.equal(sig1, sig2);
  const s = BigInt('0x' + sig1.slice(66, 130));
  const LOW_S_MAX = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
  assert.ok(s <= LOW_S_MAX, 'signature must be low-S (EIP-2)');
});

test('verifyIntentDigest rejects a high-S (malleated) signature', () => {
  // Flip s → (n - s) keeps the signature valid but high-S; the contract and
  // the JS mirror must both reject it.
  const n = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  const sig = Buffer.from(GOLDEN_SIG.replace(/^0x/, ''), 'hex');
  const s = BigInt('0x' + sig.subarray(32, 64).toString('hex'));
  const sFlip = n - s;
  const sHex = sFlip.toString(16).padStart(64, '0');
  const malleated = Buffer.concat([sig.subarray(0, 32), Buffer.from(sHex, 'hex'), sig.subarray(64, 65)]);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, '0x' + malleated.toString('hex')), false);
});

test('verifyIntentDigest rejects malformed / zeroed / wrong-length signatures', () => {
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, '0x'), false);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, '0x' + '00'.repeat(65)), false);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, GOLDEN_DIGEST, '0x' + 'ff'.repeat(64)), false);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, '0xdead', GOLDEN_SIG), false);
});

// ─── Integration: canonicalizeAssetIntent → digest → sign → verify ───────

test('canonicalizeAssetIntent output feeds the canonical digest + signature path', () => {
  const session = {
    agentId: 'agent-1',
    issuedAt: 1700000000000,
    expiresAt: 1700003600000,
  };
  const intent = {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: '100',
    recipient: '0x00000000000000000000000000000000000000b0',
    contract: '0x00000000000000000000000000000000000000c0',
    method: 'transfer',
    nonce: '1',
  };
  const canonical = canonicalizeAssetIntent(session, intent);
  // schema shape: fixed field set, 32-byte hex sessionId
  assert.equal(canonical.type, 'agent_asset_intent');
  assert.match(canonical.sessionId, /^0x[0-9a-f]{64}$/);
  assert.equal(canonical.agentId, 'agent-1');
  assert.equal(canonical.sessionIssuedAt, 1700000000000);
  assert.equal(canonical.sessionExpiresAt, 1700003600000);
  assert.equal(canonical.amount, '100');
  assert.equal(canonical.nonce, '1');

  // digest computes without throwing and sign/verify round-trips
  const digest = hashIntentDigest(canonical, GOLDEN_DOMAIN);
  const sig = signIntentDigest(digest, FIXED_PRIVKEY);
  assert.equal(verifyIntentDigest(GOLDEN_ADDR, digest, sig), true);

  // deriving again yields the SAME sessionId (deterministic from identity)
  const canonical2 = canonicalizeAssetIntent(session, intent);
  assert.equal(canonical2.sessionId, canonical.sessionId);
});

test('signSmartAccountIntent returns a Solidity-compatible payload + digest + signature', () => {
  const session = {
    agentId: 'agent-1',
    issuedAt: 1700000000000,
    expiresAt: 1700003600000,
    sessionId: '0x' + 'ab'.repeat(32),
  };
  const intent = {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: '100',
    recipient: '0x00000000000000000000000000000000000000b0',
    contract: '0x00000000000000000000000000000000000000c0',
    method: 'transfer',
    nonce: '1',
  };
  const signed = signSmartAccountIntent({ session, intent, privateKeyHex: FIXED_PRIVKEY, domain: GOLDEN_DOMAIN });
  assert.equal(signed.payload.type, 'agent_asset_intent');
  assert.equal(signed.payload.sessionId, goldenCanonical().sessionId);
  assert.equal(signed.payload.action, goldenCanonical().action);
  assert.equal(signed.payload.chain, goldenCanonical().chain);
  assert.equal(signed.payload.asset, goldenCanonical().asset);
  assert.equal(signed.payload.amount, goldenCanonical().amount);
  assert.equal(signed.payload.recipient, goldenCanonical().recipient);
  assert.equal(signed.payload.contract, goldenCanonical().contract);
  assert.equal(signed.payload.method, goldenCanonical().method);
  assert.equal(signed.payload.nonce, goldenCanonical().nonce);
  assert.equal(signed.payload.agentId, goldenCanonical().agentId);
  assert.equal(String(signed.payload.sessionIssuedAt), goldenCanonical().sessionIssuedAt);
  assert.equal(String(signed.payload.sessionExpiresAt), goldenCanonical().sessionExpiresAt);
  assert.equal(signed.digest, GOLDEN_DIGEST);
  assert.equal(signed.signature, GOLDEN_SIG);
});

test('verifySmartAccountIntent round-trips the official EVM signing path', () => {
  const session = {
    agentId: 'agent-1',
    issuedAt: 1700000000000,
    expiresAt: 1700003600000,
    sessionId: '0x' + 'cd'.repeat(32),
  };
  const intent = {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: '5',
    recipient: '0x00000000000000000000000000000000000000b0',
    contract: '0x00000000000000000000000000000000000000c0',
    method: 'transfer',
    nonce: '9',
  };
  const signed = signSmartAccountIntent({ session, intent, privateKeyHex: FIXED_PRIVKEY, domain: GOLDEN_DOMAIN });
  const ok = verifySmartAccountIntent({ address: GOLDEN_ADDR, signature: signed.signature, payload: signed.payload, domain: GOLDEN_DOMAIN });
  assert.equal(ok.valid, true);
  assert.equal(ok.digest, signed.digest);
  const bad = verifySmartAccountIntent({
    address: '0x0000000000000000000000000000000000000001',
    signature: signed.signature,
    payload: signed.payload,
    domain: GOLDEN_DOMAIN,
  });
  assert.equal(bad.valid, false);
});

test('explicit session.sessionId is honored (on-chain registration flow)', () => {
  const session = {
    agentId: 'agent-1',
    issuedAt: 1700000000000,
    expiresAt: 1700003600000,
    sessionId: '0x' + 'cd'.repeat(32),
  };
  const canonical = canonicalizeAssetIntent(session, {
    action: 'transfer', chain: 'ethereum', asset: 'USDC', amount: '5',
    recipient: '0x00000000000000000000000000000000000000b0', contract: '0x00000000000000000000000000000000000000c0', method: 'transfer', nonce: '1',
  });
  assert.equal(canonical.sessionId, '0x' + 'cd'.repeat(32));
});
