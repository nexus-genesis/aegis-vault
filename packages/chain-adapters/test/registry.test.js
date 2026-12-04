import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SUPPORTED_CHAINS,
  deriveChainAddresses,
  deriveChainAddress,
  deriveAgentFingerprint,
  deriveChainDomainSeed,
  deriveChainAddressV2,
  deriveChainAddressesV2,
  deriveChainAddressV2FromPQC,
  deriveChainAddressesV2FromPQC
} from '../src/registry.js';
import { generateKeyPair } from 'aegis-vault';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';

// Deterministic real ML-DSA-44 keypair (FIPS 204: pk 1312B / sk 2560B).
// A fixed 32-byte keygen seed makes the v1 address outputs reproducible, so the
// golden test below can lock them byte-for-byte before v2 derivation changes.
const GOLDEN_KP = ml_dsa44.keygen(new Uint8Array(32).fill(0x11));
const GOLDEN_PUB = Buffer.from(GOLDEN_KP.publicKey);
const GOLDEN_PRIV = Buffer.from(GOLDEN_KP.secretKey);

test('v1 golden: chain addresses are byte-stable', () => {
  assert.deepEqual(deriveChainAddresses(GOLDEN_PUB, GOLDEN_PRIV), {
    nexus: 'ng11pC4AA2hskEcBu6odtVz5i1EFW1erg4g7bEFJfKvP4BA7DwWTp',
    eth: '0x2A823EB225c18f99A61EF77aDcd9B4763f9B55fC',
    sol: 'HGdSLN1pKAc97yKHCsLS6ZgQA9x4FPRcJDR66qJHs1n2'
  });
});

test('SUPPORTED_CHAINS lists nexus, eth, sol', () => {
  assert.deepEqual([...SUPPORTED_CHAINS].sort(), ['eth', 'nexus', 'sol']);
});

test('deriveChainAddresses produces valid addresses on all chains', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const addrs = deriveChainAddresses(publicKey, privateKey);
  assert.match(addrs.nexus, /^ng1/);
  assert.match(addrs.eth, /^0x[0-9a-fA-F]{40}$/);
  assert.match(addrs.sol, /^[1-9A-HJ-NP-Za-km-z]+$/);
});

test('deriveChainAddress is stable and per-chain', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const nexus = deriveChainAddress('nexus', publicKey, privateKey);
  const eth = deriveChainAddress('eth', publicKey, privateKey);
  const sol = deriveChainAddress('sol', publicKey, privateKey);
  assert.match(nexus, /^ng1/);
  assert.notEqual(nexus, eth);
  assert.notEqual(eth, sol);
  assert.throws(() => deriveChainAddress('btc', publicKey, privateKey), /Unsupported chain/);
});

test('deriveChainAddresses is deterministic for the same PQC key', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const a = deriveChainAddresses(publicKey, privateKey);
  const b = deriveChainAddresses(publicKey, privateKey);
  assert.deepEqual(a, b);
});

test('deriveAgentFingerprint is a stable sha256', async () => {
  const { publicKey } = await generateKeyPair();
  const f1 = deriveAgentFingerprint(publicKey);
  const f2 = deriveAgentFingerprint(publicKey);
  assert.equal(f1, f2);
  assert.equal(f1.length, 64);
});

// ── v2: 32-byte root seed core + FromPQC normalisation ───────────────────

test('v2: deriveChainDomainSeed accepts a 32-byte root only', async () => {
  await assert.rejects(
    () => deriveChainDomainSeed(GOLDEN_PRIV, 'eth'),
    /Invalid root seed: expected 32 bytes, got 2560/
  );
  const seed = await deriveChainDomainSeed(new Uint8Array(32).fill(0x11), 'eth');
  assert.equal(seed.length, 32);
});

test('v2: address core takes a 32-byte root, not the 2560-byte PQC key', async () => {
  await assert.rejects(
    () => deriveChainAddressV2('eth', GOLDEN_PRIV),
    /Invalid root seed: expected 32 bytes, got 2560/
  );
});

test('v2: FromPQC normalises sha256(privateKey) and is deterministic', async () => {
  const a = await deriveChainAddressesV2FromPQC(GOLDEN_PRIV);
  const b = await deriveChainAddressesV2FromPQC(GOLDEN_PRIV);
  assert.deepEqual(a, b);
  // The convenience path must equal the core path with sha256(key) as root.
  const expectedEth = await deriveChainAddressV2('eth', sha256(GOLDEN_PRIV));
  assert.equal(a.eth, expectedEth);
});

test('v2: addresses differ from v1 and are per-chain independent', async () => {
  const v1 = deriveChainAddresses(GOLDEN_PUB, GOLDEN_PRIV);
  const v2 = await deriveChainAddressesV2FromPQC(GOLDEN_PRIV);
  assert.notEqual(v2.eth, v1.eth);
  assert.notEqual(v2.sol, v1.sol);
  assert.notEqual(v2.eth, v2.sol);
});

test('v2: rotation version changes the derived address', async () => {
  const one = await deriveChainAddressV2FromPQC('eth', GOLDEN_PRIV, { version: 1 });
  const two = await deriveChainAddressV2FromPQC('eth', GOLDEN_PRIV, { version: 2 });
  assert.notEqual(one, two);
});

test('v2: addresses have valid formats', async () => {
  const { eth, sol } = await deriveChainAddressesV2FromPQC(GOLDEN_PRIV);
  assert.match(eth, /^0x[0-9a-fA-F]{40}$/);
  assert.match(sol, /^[1-9A-HJ-NP-Za-km-z]+$/);
});