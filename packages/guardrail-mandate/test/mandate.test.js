import { test } from 'node:test';
import assert from 'node:assert/strict';

import { signIntentDigest, hashIntentDigest, addressForPrivateKey } from 'aegis-chain-eth';
import {
  DOMAIN,
  DOMAIN_STRING,
  canonicalizeMandate,
  mandateDigest,
  verifyMandate,
  verifyAuthorization,
} from '../src/index.js';

// ─── Vectors from spec §14 ────────────────────────────────────────────────
const OWNER_KEY = '0x1111111111111111111111111111111111111111111111111111111111111111';
const AGENT_KEY = '0x2222222222222222222222222222222222222222222222222222222222222222';
const OWNER_ADDR = '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A';
const AGENT_ADDR = '0x1563915e194D8CfBA1943570603F7606A3115508';
const SESSION_ID = '0x' + 'ab'.repeat(32);
const NOW = 1700000001000;

const CANONICAL =
  '{"v":1,"account":"0x00000000000000000000000000000000000000ac","sessionId":"0xabababababababababababababababababababababababababababababababab","agentId":"agent-1","agentKey":"0x1563915e194d8cfba1943570603f7606a3115508","chainId":84532,"asset":"0x036cbd53842c5426634e7929541ec2318f3dcf7e","maxPerTx":"10000","maxDaily":"50000","issuedAt":1700000000000,"expiresAt":1700003600000}';

const BODY_HASH = '0x864ece58f1d446aab5f1fcc8d195d4a4e457b411741e603fd48a044cf6be63d4';
const MANDATE_DIGEST = '0x99c751482db0eff7659c1a71996b89ead23d77960957544c374947e7ccc0096e';
const MANDATE_SIG =
  '0x03a774f8f123ad8ce3460a40b02b514be5c7d5369d733835f873c76764299f840234170ac5dac4a25d660f65af4e67f05be8a0e74c218772718120644eeb5cd51c';

const INTENT = {
  sessionId: SESSION_ID,
  action: 'transfer',
  chain: 'ethereum',
  asset: 'USDC',
  amount: 10000,
  recipient: '0x000000000000000000000000000000000000dEaD',
  contract: '0x036cbd53842c5426634e7929541ec2318f3dcf7e',
  method: 'transfer',
  nonce: 1,
  agentId: 'agent-1',
  sessionIssuedAt: 1700000000000,
  sessionExpiresAt: 1700003600000,
};

const INTENT_DIGEST = '0x58d15e5ecf12053c8eaf6f1474ad6b45f68d407cf33822af233adf4cc55e5f35';
const INTENT_SIG =
  '0xa8d94755e0543ee4dad2e48d0d305d58f1bc9638309cf5d9e925e3b2199c6b847d0e65f6d8fdc3a3860e57d094cdfb0da720c59199c7ea0744a1432cdd5d17cf1c';
const INTENT_DOMAIN = { chainId: 84532, verifyingContract: '0x00000000000000000000000000000000000000ac' };

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function mandateFromVectors(overrides = {}) {
  return { ...JSON.parse(CANONICAL), ...overrides };
}

function signMandate(mandate, key = OWNER_KEY) {
  return signIntentDigest(mandateDigest(canonicalizeMandate(mandate)), key);
}

function toHighS(signatureHex) {
  const raw = signatureHex.slice(2);
  const r = raw.slice(0, 64);
  const s = BigInt('0x' + raw.slice(64, 128));
  const v = Number('0x' + raw.slice(128));
  const flipped = (SECP256K1_N - s).toString(16).padStart(64, '0');
  const nextV = v === 27 ? 28 : 27;
  return '0x' + r + flipped + nextV.toString(16);
}

// ─── §14.1 keys ───────────────────────────────────────────────────────────

test('vector keys derive the documented addresses', () => {
  assert.equal(addressForPrivateKey(OWNER_KEY), OWNER_ADDR);
  assert.equal(addressForPrivateKey(AGENT_KEY), AGENT_ADDR);
});

// ─── §6 digest ────────────────────────────────────────────────────────────

test('domain separator is frozen for v1', () => {
  assert.equal(DOMAIN_STRING, 'NEXUSGENESIS_SPEND_MANDATE_V1');
  assert.equal(DOMAIN, '0x36cf224f3f5967bec058a130e29e6b205393afce6d1931a8b8587ce115b4c004');
});

test('canonicalization reproduces the vector byte-for-byte', () => {
  assert.equal(canonicalizeMandate(mandateFromVectors()), CANONICAL);
});

test('mandate digest matches §14.2', () => {
  assert.equal(mandateDigest(CANONICAL), MANDATE_DIGEST);
  assert.equal(mandateDigest(Buffer.from(CANONICAL, 'utf8')), MANDATE_DIGEST);
});

// ─── §8.1 mandate verification ────────────────────────────────────────────

test('§14.2 mandate verifies against the owner', () => {
  const result = verifyMandate(CANONICAL, {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
    chainId: 84532,
    acceptedAssets: ['0x036cbd53842c5426634e7929541ec2318f3dcf7e'],
  });
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.digest, MANDATE_DIGEST);
});

test('base64url-encoded mandate verifies identically', () => {
  const encoded = Buffer.from(CANONICAL, 'utf8').toString('base64url');
  const result = verifyMandate(encoded, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: NOW });
  assert.equal(result.ok, true, result.reason);
});

test('tampered limit keeps the signature but fails recovery', () => {
  const tampered = JSON.stringify(mandateFromVectors({ maxPerTx: '20000' }));
  const result = verifyMandate(tampered, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: NOW });
  assert.equal(result.code, 'MANDATE_BAD_SIGNATURE');
});

test('checksum casing is rejected as non-canonical', () => {
  const result = verifyMandate(CANONICAL.replace('0x00000000000000000000000000000000000000ac', '0x00000000000000000000000000000000000000Ac'), {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_MALFORMED');
});

test('whitespace is rejected as non-canonical', () => {
  const result = verifyMandate(CANONICAL.replace('"v":1', '"v": 1'), {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_MALFORMED');
});

test('duplicate keys are rejected', () => {
  const result = verifyMandate(CANONICAL.replace('"v":1', '"v":1,"v":1'), {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_MALFORMED');
});

test('unknown keys are rejected', () => {
  const result = verifyMandate(CANONICAL.replace('"expiresAt"', '"extra":1,"expiresAt"'), {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_MALFORMED');
});

test('high-s signatures are rejected (EIP-2)', () => {
  const result = verifyMandate(CANONICAL, {
    signature: toHighS(MANDATE_SIG),
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_BAD_SIGNATURE');
});

test('expired mandate is rejected', () => {
  const result = verifyMandate(CANONICAL, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: 1700003600001 });
  assert.equal(result.code, 'MANDATE_EXPIRED');
});

test('issuedAt too far in the future is rejected', () => {
  const result = verifyMandate(CANONICAL, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: 1699999000000 });
  assert.equal(result.code, 'MANDATE_EXPIRED');
});

test('wrong chain is rejected', () => {
  const result = verifyMandate(CANONICAL, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: NOW, chainId: 1 });
  assert.equal(result.code, 'MANDATE_WRONG_CHAIN');
});

test('unsupported asset is rejected', () => {
  const result = verifyMandate(CANONICAL, {
    signature: MANDATE_SIG,
    owner: OWNER_ADDR,
    now: NOW,
    acceptedAssets: ['0x000000000000000000000000000000000000dEaD'],
  });
  assert.equal(result.code, 'MANDATE_UNSUPPORTED_ASSET');
});

test('revoked session is rejected when reconciled on-chain', () => {
  const result = verifyMandate(CANONICAL, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: NOW, revoked: true });
  assert.equal(result.code, 'MANDATE_REVOKED');
});

test('a mandate signed by the agent key is not a valid owner mandate', () => {
  const result = verifyMandate(CANONICAL, {
    signature: signIntentDigest(MANDATE_DIGEST, AGENT_KEY),
    owner: OWNER_ADDR,
    now: NOW,
  });
  assert.equal(result.code, 'MANDATE_BAD_SIGNATURE');
});

test('missing owner throws instead of returning ok', () => {
  assert.throws(() => verifyMandate(CANONICAL, { signature: MANDATE_SIG }), TypeError);
});

// ─── §8.2 authorization ───────────────────────────────────────────────────

async function verifiedMandate() {
  const result = verifyMandate(CANONICAL, { signature: MANDATE_SIG, owner: OWNER_ADDR, now: NOW });
  assert.equal(result.ok, true);
  return result.mandate;
}

async function authorize(overrides = {}, opts = {}) {
  const mandate = await verifiedMandate();
  const intent = { ...INTENT, ...overrides };
  const signature = opts.signature || signIntentDigest(hashIntentDigest(intent, INTENT_DOMAIN), AGENT_KEY);
  return verifyAuthorization({ mandate, intent, signature, recipient: intent.recipient, nonceHighWater: 0, dailySpent: 0, ...opts });
}

test('§14.3 authorization verifies against the mandate', async () => {
  assert.equal(hashIntentDigest(INTENT, INTENT_DOMAIN), INTENT_DIGEST);
  const result = await authorize({}, { signature: INTENT_SIG });
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.digest, INTENT_DIGEST);
});

test('payment above maxPerTx is rejected', async () => {
  const result = await authorize({ amount: 10001 });
  assert.equal(result.code, 'AUTH_OVER_LIMIT');
});

test('payment above the remaining daily budget is rejected', async () => {
  const result = await authorize({ amount: 9000 }, { dailySpent: 45000 });
  assert.equal(result.code, 'AUTH_OVER_LIMIT');
});

test('replayed nonce is rejected', async () => {
  const result = await authorize({ nonce: 3 }, { nonceHighWater: 3 });
  assert.equal(result.code, 'AUTH_REPLAY');
});

test('paying a different token is rejected', async () => {
  const result = await authorize({ contract: '0x000000000000000000000000000000000000dEaD' });
  assert.equal(result.code, 'AUTH_SCOPE_MISMATCH');
});

test('paying a different merchant is rejected', async () => {
  const result = await authorize({}, { recipient: '0x000000000000000000000000000000000000bEEF' });
  assert.equal(result.code, 'AUTH_SCOPE_MISMATCH');
});

test('a different session window is rejected', async () => {
  const result = await authorize({ sessionExpiresAt: 1700007200000 });
  assert.equal(result.code, 'AUTH_SCOPE_MISMATCH');
});

test('an authorization signed by the owner is rejected', async () => {
  const result = await authorize({}, { signature: signIntentDigest(INTENT_DIGEST, OWNER_KEY) });
  assert.equal(result.code, 'AUTH_BAD_SIGNATURE');
});

test('retargeting the amount after signing is rejected', async () => {
  const result = await authorize({ amount: 10000 }, { signature: INTENT_SIG, });
  assert.equal(result.ok, true);
  const retargeted = await authorize({ amount: 9999 }, { signature: INTENT_SIG, recipient: INTENT.recipient });
  assert.equal(retargeted.code, 'AUTH_BAD_SIGNATURE');
});
