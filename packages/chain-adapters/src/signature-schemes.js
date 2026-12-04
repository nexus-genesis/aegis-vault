/**
 * aegis-chain-adapters —signature-scheme registry (PHASE 3)
 *
 * A Smart Account session records WHICH scheme its agent credential uses
 * (`signatureScheme`). Verification is dispatched through this registry so an
 * unknown scheme fails closed instead of silently falling back to whichever
 * credential happens to be present — the v1 ambiguity where a session holding
 * both a PQC key and an EVM address always used the EVM address.
 *
 * Two schemes ship today:
 *   - `ecdsa-secp256k1`  EVM EIP-712 digest signature (Solidity parity path)
 *   - `ml-dsa-44`        ML-DSA-44 / FIPS 204 JSON payload signature (PQC path)
 *
 * NOTE: the JS `ml-dsa-44` verifier is the REAL @noble/post-quantum
 * implementation — the scheme name is the FIPS 204 name for what this repo
 * historically called "Dilithium2".
 */
import { verify as verifyPqcSignature, PQC_SCHEME_ID, PQC_SCHEME_VERSION } from 'aegis-vault';
import {
  SIGNATURE_SCHEME_ECDSA,
  hashIntentDigest,
  verifyIntentDigest,
} from 'aegis-chain-eth';

/** Normalise a Buffer | hex-string | Uint8Array to a Buffer. */
function toBuffer(value) {
  if (Buffer.isBuffer(value)) return value;
  if (typeof value === 'string') return Buffer.from(value.replace(/^0x/i, ''), 'hex');
  return Buffer.from(value);
}

const ECDSA_SECP256K1 = Object.freeze({
  id: SIGNATURE_SCHEME_ECDSA,
  version: 1,
  credential: 'evm',
  description: 'secp256k1 EIP-712 digest signature',
  /**
   * @param {{payload: object, signature: string|Buffer, agentEvmAddress: string,
   *          domain: object}} input
   * @returns {boolean}
   */
  verify({ payload, signature, agentEvmAddress, domain } = {}) {
    if (!agentEvmAddress) return false;
    try {
      const digest = hashIntentDigest(payload, domain);
      return verifyIntentDigest(agentEvmAddress, digest, signature);
    } catch {
      return false;
    }
  },
});

const ML_DSA_44 = Object.freeze({
  id: PQC_SCHEME_ID,
  version: PQC_SCHEME_VERSION,
  credential: 'pqc',
  description: 'ML-DSA-44 (FIPS 204) JSON payload signature',
  /**
   * @param {{message?: string, payload?: object, signature: string|Buffer,
   *          agentPublicKey: string|Buffer}} input
   * @returns {Promise<boolean>}
   */
  async verify({ message, payload, signature, agentPublicKey } = {}) {
    if (!agentPublicKey) return false;
    const body = message ?? JSON.stringify(payload);
    try {
      return await verifyPqcSignature(body, toBuffer(signature), toBuffer(agentPublicKey));
    } catch {
      return false;
    }
  },
});

/** Known schemes keyed by id. */
export const SIGNATURE_SCHEMES = Object.freeze({
  [ECDSA_SECP256K1.id]: ECDSA_SECP256K1,
  [ML_DSA_44.id]: ML_DSA_44,
});

/** True when `id` names a supported scheme. */
export function isKnownSignatureScheme(id) {
  return Object.prototype.hasOwnProperty.call(SIGNATURE_SCHEMES, id);
}

/**
 * Look up a scheme, failing closed on an unknown id.
 * @param {string} id
 * @returns {object}
 */
export function getSignatureScheme(id) {
  const scheme = SIGNATURE_SCHEMES[id];
  if (!scheme) throw new Error(`UnknownSignatureScheme(${id})`);
  return scheme;
}

/**
 * Dispatch verification to the named scheme. Unknown schemes throw (the caller
 * must fail closed); a malformed input yields `false` from the scheme itself.
 * @param {string} id
 * @param {object} input
 * @returns {boolean|Promise<boolean>}
 */
export function verifyWithScheme(id, input) {
  return getSignatureScheme(id).verify(input);
}

/**
 * Infer the default scheme from a SINGLE credential supplied at registration.
 * Returns null when both credentials are present — that case is ambiguous and
 * the caller must pass an explicit `signatureScheme`.
 * @param {{agentPublicKey?: string|Buffer, agentEvmAddress?: string}} [creds]
 * @returns {string|null}
 */
export function defaultSignatureSchemeForCredential({ agentPublicKey, agentEvmAddress } = {}) {
  if (agentEvmAddress && agentPublicKey) return null;
  if (agentEvmAddress) return ECDSA_SECP256K1.id;
  if (agentPublicKey) return ML_DSA_44.id;
  return null;
}

export default {
  SIGNATURE_SCHEMES,
  isKnownSignatureScheme,
  getSignatureScheme,
  verifyWithScheme,
  defaultSignatureSchemeForCredential,
};
