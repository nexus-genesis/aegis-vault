/**
 * aegis-chain-adapters —multi-chain address registry
 *
 * One PQC root identity →addresses on every supported chain:
 *   - Aegis Vault native: ng1 + Base58 (Dilithium2)
 *   - Ethereum:            secp256k1 →EIP-55 address (HKDF derived)
 *   - Solana:              ed25519 →base58 address (HKDF derived)
 *
 * The PQC Dilithium2 key is the root; ETH/SOL keys are deterministic
 * secondary derivations. No private material is ever emitted by registry — * only addresses and public keys.
 */
import { generateAddress, hash, deriveDomainSeed, DERIVATION_DOMAINS, DERIVATION_VERSION } from 'aegis-vault';
import { deriveEthWallet, deriveEthWalletFromPQC } from 'aegis-chain-eth';
import { deriveSolWallet, deriveSolWalletFromPQC } from 'aegis-chain-sol';
import { sha256 } from '@noble/hashes/sha2.js';

export const SUPPORTED_CHAINS = ['nexus', 'eth', 'sol'];

/**
 * Derive addresses on all supported chains from a PQC key pair.
 * @param {Buffer} pqcPublicKey  Dilithium2 public key
 * @param {Buffer} pqcPrivateKey Dilithium2 private key
 * @returns {{ nexus: string, eth: string, sol: string }}
 */
export function deriveChainAddresses(pqcPublicKey, pqcPrivateKey) {
  const nexus = generateAddress(pqcPublicKey);
  const eth = deriveEthWalletFromPQC(pqcPrivateKey).address;
  const sol = deriveSolWalletFromPQC(pqcPrivateKey).address;
  return { nexus, eth, sol };
}

/**
 * Derive a single-chain address from a PQC key pair.
 * @param {'nexus'|'eth'|'sol'} chain
 * @param {Buffer} pqcPublicKey
 * @param {Buffer} pqcPrivateKey
 * @returns {string}
 */
export function deriveChainAddress(chain, pqcPublicKey, pqcPrivateKey) {
  switch (chain) {
    case 'nexus':
      return generateAddress(pqcPublicKey);
    case 'eth':
      return deriveEthWalletFromPQC(pqcPrivateKey).address;
    case 'sol':
      return deriveSolWalletFromPQC(pqcPrivateKey).address;
    default:
      throw new Error(`Unsupported chain: ${chain}`);
  }
}

/**
 * Compute a stable agent fingerprint from the PQC public key.
 * @param {Buffer} pqcPublicKey
 * @returns {string} sha256 hex
 */
export function deriveAgentFingerprint(pqcPublicKey) {
  return hash(pqcPublicKey, 'sha256');
}

// ── v2: root→chain domain-separated derivation (PHASE2 audit) ─────────────

/**
 * v2 chain derivation: a 32-byte root seed is first bound to an explicit
 * 'chain-key' PURPOSE domain (per chain), and only then handed to the chain
 * adapter's internal HKDF. This closes the root→sub domain-separation gap of
 * v1, where the raw PQC private key entered every chain's HKDF directly.
 *
 * Contract:
 *   - deriveChainDomainSeed / deriveChainAddressV2 / deriveChainAddressesV2
 *     take a **32-byte root seed**.
 *   - the *FromPQC helpers accept the real Dilithium2 / ML-DSA-44 private key
 *     (2560 bytes) and normalise it with SHA-256 first.
 *
 * v1 (default) is kept byte-for-byte: existing addresses must never change.
 * New deployments should use the V2 functions and record derivationVersion=2
 * alongside the agent identity.
 */
const ROOT_SEED_LENGTH = 32;

/**
 * Derive a v2 domain seed for one chain from a 32-byte root seed.
 * @param {Buffer|Uint8Array} rootSeed 32-byte root seed
 * @param {'eth'|'sol'} chain
 * @param {{version?: number}} [options] rotation version (default 1)
 * @returns {Promise<Buffer>} 32-byte chain domain seed
 */
export async function deriveChainDomainSeed(rootSeed, chain, options = {}) {
  const seed = rootSeed == null ? null : Buffer.from(rootSeed);
  if (!seed || seed.length !== ROOT_SEED_LENGTH) {
    throw new Error(`Invalid root seed: expected ${ROOT_SEED_LENGTH} bytes, got ${seed ? seed.length : 0}`);
  }
  return deriveDomainSeed(seed, {
    domain: DERIVATION_DOMAINS.CHAIN_KEY,
    chain,
    version: options.version ?? 1
  });
}

/**
 * v2: derive a single-chain address from a 32-byte root seed.
 * @param {'eth'|'sol'} chain
 * @param {Buffer|Uint8Array} rootSeed
 * @param {{version?: number}} [options]
 * @returns {Promise<string>}
 */
export async function deriveChainAddressV2(chain, rootSeed, options = {}) {
  const seed = await deriveChainDomainSeed(rootSeed, chain, options);
  switch (chain) {
    case 'eth':
      return deriveEthWallet(seed).address;
    case 'sol':
      return deriveSolWallet(seed).address;
    default:
      throw new Error(`v2 derivation unsupported for chain: ${chain}`);
  }
}

/**
 * v2: derive addresses on all domain-separated chains from a 32-byte root seed.
 * @param {Buffer|Uint8Array} rootSeed
 * @param {{version?: number}} [options]
 * @returns {Promise<{ eth: string, sol: string }>}
 */
export async function deriveChainAddressesV2(rootSeed, options = {}) {
  const [eth, sol] = await Promise.all([
    deriveChainAddressV2('eth', rootSeed, options),
    deriveChainAddressV2('sol', rootSeed, options)
  ]);
  return { eth, sol };
}

/**
 * Convenience: derive a v2 single-chain address from a real PQC private key
 * (Dilithium2 / ML-DSA-44, 2560 bytes). The key is normalised to a 32-byte
 * root seed with SHA-256 before domain-separated derivation.
 * @param {'eth'|'sol'} chain
 * @param {Buffer|Uint8Array} pqcPrivateKey
 * @param {{version?: number}} [options]
 * @returns {Promise<string>}
 */
export async function deriveChainAddressV2FromPQC(chain, pqcPrivateKey, options = {}) {
  return deriveChainAddressV2(chain, sha256(Buffer.from(pqcPrivateKey)), options);
}

/**
 * Convenience: derive all v2 chain addresses from a real PQC private key.
 * @param {Buffer|Uint8Array} pqcPrivateKey
 * @param {{version?: number}} [options]
 * @returns {Promise<{ eth: string, sol: string }>}
 */
export async function deriveChainAddressesV2FromPQC(pqcPrivateKey, options = {}) {
  return deriveChainAddressesV2(sha256(Buffer.from(pqcPrivateKey)), options);
}

export default {
  SUPPORTED_CHAINS,
  DERIVATION_VERSION,
  deriveChainAddresses,
  deriveChainAddress,
  deriveAgentFingerprint,
  deriveChainDomainSeed,
  deriveChainAddressV2,
  deriveChainAddressesV2,
  deriveChainAddressV2FromPQC,
  deriveChainAddressesV2FromPQC
};