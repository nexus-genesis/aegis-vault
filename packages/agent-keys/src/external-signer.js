/**
 * aegis-vault — External KMS/HSM Signer adapter (task 7 / P1-1)
 *
 * DESIGN
 * ──────
 * Local `spawnSigner()` still receives the encrypted envelope + decryption
 * password from the parent process, so a fully compromised parent can decrypt
 * the key offline (SIGNER_SECURITY_MODEL.parentCompromiseConfidentiality =
 * 'not-addressed'). This module provides the external-key architecture instead:
 * the ML-DSA private key never enters this process and there is NO envelope or
 * password. The parent only asks an external provider (KMS/HSM/remote HSM
 * gateway / PKCS#11 bridge) to sign a message with a provider-held keyId.
 *
 * TRUST BOUNDARY / THREAT MODEL
 * ──────────────────────────────
 *   - Key material: never in parent or worker memory; must live inside the
 *     provider's KMS/HSM boundary.
 *   - Parent fully compromised: cannot recover the private key from this
 *     process. However, a compromised parent holding VALID provider
 *     credentials can request signatures through the provider up to whatever
 *     provider-side policy/IAM/signing conditions allow. Real protection is
 *     therefore PROVIDER-SIDE authentication, authorization, key policy,
 *     rate limits and (ideally) an independent approval service — not this
 *     file. This module is the client adapter + protocol guards.
 *   - No local envelope/password is accepted or sent: removing parent-held
 *     password is structural for the KMS/HSM path.
 *   - Signature verification: every returned signature is locally verified
 *     against the configured ML-DSA public key before being returned to the
 *     caller (fail-closed on malformed/wrong-key/invalid signatures).
 *   - Channel guards mirror the local worker: `signMessage` refuses
 *     hash-shaped messages and `agent_asset_intent` JSON payloads; value
 *     signing must use `sign()`/`signIntent()`.
 *   - Optional `policy` checks are CLIENT-SIDE defense-in-depth only; a
 *     compromised parent can bypass them. Provider-side/on-chain policy is
 *     required for real authorization.
 *
 * PROVIDER CONTRACT
 * ─────────────────
 *   provider = {
 *     async sign({ keyId, message, scheme }) -> { signature: string|Uint8Array }
 *   }
 *   - `message` is the exact UTF-8 string/bytes to sign as-is (ML-DSA pure
 *     signing, scheme 'ml-dsa-44'); it is NOT pre-hashed.
 *   - `signature` is the raw ML-DSA-44 signature (2420 bytes) as hex
 *     (0x-prefixed) or bytes.
 *
 * HTTP PROVIDER CONTRACT (createHttpProvider)
 * ───────────────────────────────────────────
 *   POST {url}
 *   Authorization: Bearer <token> (when token configured)
 *   Content-Type: application/json
 *   Body: {"operation":"sign","keyId":"...","scheme":"ml-dsa-44","message":"<exact string>"}
 *   Response 2xx: {"signature":"0x<4840 hex chars>"}
 *   - URL must be https:// (http:// is accepted only for localhost/127.0.0.1
 *     so local tests work). The token is never included in error messages.
 *
 * STATUS (honest)
 * ───────────────
 *   - Adapter + HTTP provider implemented and mock-tested (local HTTP signer
 *     that holds a test key). This proves the parent/worker boundary has no
 *     private key and no password/envelope flow.
 *   - NOT verified against a real cloud KMS/HSM/PKCS#11 appliance; provider
 *     provisioning, IAM policy, TLS/mTLS, monitoring and credential rotation
 *     are deployment work. `R-P1-1` therefore stays open until a real provider
 *     is deployed and reviewed; the legacy local `spawnSigner` path remains
 *     'not-addressed' for parent compromise.
 */

import { verify, PQC_SCHEME_ID, DILITHIUM2_PUBLIC_KEY_LENGTH, DILITHIUM2_SIGNATURE_LENGTH } from './pqc.js';
import { generateAddress } from './address.js';
import { checkSpendAllowedTiered } from './takeover.js';

const EXTERNAL_SIGNER_TIMEOUT_MS = 30000;
const SIGN_MESSAGE_MAX_BYTES = 64 * 1024;
const HASH_SHAPED_RE = /^(?:0x)?[0-9a-fA-F]{64}$/;

/**
 * Machine-readable trust boundary for external KMS/HSM signing.
 * Do not present client-side adapter alone as closing parent-compromise risk.
 */
export const EXTERNAL_SIGNER_SECURITY_MODEL = Object.freeze({
  isolation: 'external-kms-hsm-provider',
  keyMaterialInProcess: false,
  requiresEnvelopeOrPassword: false,
  parentCompromiseConfidentiality: 'depends-on-provider-auth-and-key-policy',
  localWorkerParentCompromise: 'not-addressed',
  signatureVerifiedAgainstPublicKey: true,
  notes: 'The private key must live inside the KMS/HSM provider. A compromised parent with valid provider credentials can still request signatures within provider policy; configure IAM/key policy/rate limits and an independent approval path.',
});

function normalizePublicKey(publicKey) {
  let buf;
  if (Buffer.isBuffer(publicKey)) buf = Buffer.from(publicKey);
  else if (publicKey instanceof Uint8Array) buf = Buffer.from(publicKey);
  else if (typeof publicKey === 'string' && /^(?:0x)?[0-9a-fA-F]+$/.test(publicKey)) {
    buf = Buffer.from(publicKey.replace(/^0x/i, ''), 'hex');
  } else {
    throw new Error('External signer requires the ML-DSA public key (hex or bytes)');
  }
  if (buf.length !== DILITHIUM2_PUBLIC_KEY_LENGTH) {
    throw new Error(`Invalid ML-DSA public key length: ${buf.length}, expected: ${DILITHIUM2_PUBLIC_KEY_LENGTH}`);
  }
  return buf;
}

function normalizeSignatureHex(raw) {
  let buf;
  if (Buffer.isBuffer(raw)) buf = Buffer.from(raw);
  else if (raw instanceof Uint8Array) buf = Buffer.from(raw);
  else if (typeof raw === 'string') {
    const hex = raw.replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
      throw new Error('External signer returned a non-hex signature');
    }
    buf = Buffer.from(hex, 'hex');
  } else {
    throw new Error('External signer returned no signature');
  }
  if (buf.length !== DILITHIUM2_SIGNATURE_LENGTH) {
    throw new Error(`External signer returned invalid ML-DSA signature length: ${buf.length}, expected: ${DILITHIUM2_SIGNATURE_LENGTH}`);
  }
  return '0x' + buf.toString('hex');
}

function extractIntentAmount(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { error: 'Invalid intent payload (must be an object)' };
  }
  if (payload.type !== 'agent_asset_intent') {
    return { error: 'Invalid intent payload (missing type=agent_asset_intent)' };
  }
  const amount = payload.amount;
  if (amount === undefined || amount === null || String(amount).trim() === '') {
    return { error: 'Intent payload carries no amount (fail-closed)' };
  }
  let amountBig;
  try {
    const s = String(amount).trim();
    if (s === '') throw new Error('empty');
    amountBig = BigInt(s);
    if (amountBig < 0n) throw new Error('negative');
  } catch {
    return { error: `Invalid amount in intent payload: ${amount}` };
  }
  return { amount: String(amountBig) };
}

function withTimeout(promise, timeoutMs, message) {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return Promise.reject(new Error('Timeout must be a positive number'));
  }
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

// ─── Handle ──────────────────────────────────────────────────────────────

/**
 * Handle to an external KMS/HSM signer. It never has access to private key
 * material or a decryption password.
 */
export class ExternalSignerHandle {
  constructor({ provider, keyId = 'default', publicKey, address, policy, timeoutMs = EXTERNAL_SIGNER_TIMEOUT_MS } = {}) {
    if (!provider || typeof provider.sign !== 'function') {
      throw new Error('External signer requires a provider with a sign() function');
    }
    if (!keyId || typeof keyId !== 'string') {
      throw new Error('External signer requires a non-empty string keyId');
    }
    const pubBuf = normalizePublicKey(publicKey);
    const derived = generateAddress(pubBuf);
    if (address && String(address).toLowerCase() !== derived.toLowerCase()) {
      throw new Error('Configured address does not match the ML-DSA public key');
    }
    this._provider = provider;
    this._keyId = keyId;
    this._timeoutMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : EXTERNAL_SIGNER_TIMEOUT_MS;
    this._policy = policy && typeof policy === 'object' ? policy : {};
    this.publicKey = pubBuf;
    this.publicKeyHex = pubBuf.toString('hex');
    this.address = derived;
    this._closed = false;
  }

  async _request(message, { timeoutMs = this._timeoutMs } = {}) {
    if (this._closed) throw new Error('External signer is closed');
    if (typeof message !== 'string' || message.length === 0) {
      throw new Error('Invalid signing message');
    }
    const call = Promise.resolve().then(() => this._provider.sign({
      keyId: this._keyId,
      message,
      scheme: PQC_SCHEME_ID,
    }));
    // Avoid unhandled rejection if the timeout wins the race.
    call.catch(() => {});
    const response = await withTimeout(
      call,
      timeoutMs,
      `External signer timeout (${timeoutMs}ms)`,
    );
    const raw = response && typeof response === 'object' && 'signature' in response
      ? response.signature
      : response;
    const sigHex = normalizeSignatureHex(raw);
    const sigBuf = Buffer.from(sigHex.slice(2), 'hex');
    const ok = await verify(message, sigBuf, this.publicKey);
    if (!ok) {
      throw new Error('External signer returned a signature that does not verify against the configured public key (fail-closed)');
    }
    return sigHex;
  }

  _applyPolicy(amount) {
    if (!this._policy.type) return null;
    if (amount === undefined || amount === null) {
      throw new Error('Policy is configured but the signing request carries no amount (fail-closed)');
    }
    const result = checkSpendAllowedTiered(this._policy, { amount });
    if (!result.allowed) throw new Error(result.reason || 'Policy denied');
    if (result.tier === 'medium-timelock') {
      return { timelocked: true, timelockMs: result.timelockMs, scheduledAt: result.scheduledAt };
    }
    return null;
  }

  /**
   * Sign a 0x-prefixed hex hash (legacy channel) with optional client-side
   * policy check. Under an envelope-bound-style policy callers should prefer
   * signIntent() so amount and message are the same object.
   */
  async sign(hash, { amount, timeoutMs } = {}) {
    if (this._closed) throw new Error('External signer is closed');
    if (!hash || typeof hash !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hash)) {
      throw new Error('Invalid hash — must be 0x-prefixed hex string');
    }
    if (this._policy.type || amount !== undefined) {
      const timelock = this._applyPolicy(amount);
      if (timelock) return timelock;
    }
    return this._request(hash, { timeoutMs });
  }

  /** Sign a policy-less non-hash metadata message. */
  async signMessage(message, { timeoutMs } = {}) {
    if (this._closed) throw new Error('External signer is closed');
    if (!message || typeof message !== 'string' || message.length === 0) {
      throw new Error('Invalid message — must be a non-empty string');
    }
    if (HASH_SHAPED_RE.test(message)) {
      throw new Error('signMessage refuses hash-shaped messages — value-bearing hashes must go through sign() with policy (INV-002)');
    }
    let parsed;
    try { parsed = JSON.parse(message); } catch { parsed = null; }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        && parsed.type === 'agent_asset_intent') {
      throw new Error('signMessage refuses asset-intent payloads — value-bearing intents must go through signIntent() with policy (INV-002/P0-4)');
    }
    if (Buffer.byteLength(message, 'utf8') > SIGN_MESSAGE_MAX_BYTES) {
      throw new Error(`Message exceeds ${SIGN_MESSAGE_MAX_BYTES} bytes`);
    }
    return this._request(message, { timeoutMs });
  }

  /** Sign a structured agent_asset_intent payload (amount inside signed bytes). */
  async signIntent(payload, { timeoutMs } = {}) {
    if (this._closed) throw new Error('External signer is closed');
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('Invalid intent payload — must be an object');
    }
    const extraction = extractIntentAmount(payload);
    if (extraction.error) throw new Error(extraction.error);
    const payloadStr = JSON.stringify(payload);
    if (Buffer.byteLength(payloadStr, 'utf8') > SIGN_MESSAGE_MAX_BYTES) {
      throw new Error(`Payload exceeds ${SIGN_MESSAGE_MAX_BYTES} bytes`);
    }
    const timelock = this._applyPolicy(extraction.amount);
    if (timelock) return timelock;
    return this._request(payloadStr, { timeoutMs });
  }

  async ping() {
    if (this._closed) throw new Error('External signer is closed');
    return true;
  }

  async close() {
    this._closed = true;
  }
}

/**
 * Create an external KMS/HSM signer handle.
 * @param {object} opts
 * @param {{sign: Function}} opts.provider
 * @param {string} [opts.keyId='default']
 * @param {string|Buffer|Uint8Array} opts.publicKey
 * @param {string} [opts.address]
 * @param {object} [opts.policy]
 * @param {number} [opts.timeoutMs]
 */
export function createExternalSigner(opts = {}) {
  return new ExternalSignerHandle(opts);
}

/**
 * Create a generic HTTP KMS/HSM bridge provider. See HTTP PROVIDER CONTRACT.
 */
export function createHttpProvider({
  url,
  token = null,
  keyId = 'default',
  headers = {},
  timeoutMs = 15000,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!url || typeof url !== 'string') throw new Error('HTTP provider requires a url');
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('HTTP provider url is invalid');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('HTTP provider url must use https:// (http:// allowed only for localhost/127.0.0.1)');
  }
  if (typeof fetchImpl !== 'function') throw new Error('HTTP provider requires fetch');

  return {
    keyId,
    async sign({ keyId: callKeyId, message, scheme = PQC_SCHEME_ID } = {}) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetchImpl(url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(token ? { authorization: `Bearer ${token}` } : {}),
            ...headers,
          },
          body: JSON.stringify({
            operation: 'sign',
            keyId: callKeyId ?? keyId,
            scheme,
            message,
          }),
          signal: controller.signal,
        });
        if (!res || !res.ok) {
          throw new Error(`External signer provider HTTP ${res ? res.status : 'no response'}`);
        }
        let json;
        try {
          json = await res.json();
        } catch {
          throw new Error('External signer provider returned invalid JSON');
        }
        if (!json || !('signature' in json)) {
          throw new Error('External signer provider returned no signature');
        }
        return { signature: json.signature };
      } catch (err) {
        if (err && err.name === 'AbortError') {
          throw new Error(`External signer provider timed out after ${timeoutMs}ms`);
        }
        const raw = String(err?.message ?? err);
        throw new Error(token ? raw.split(token).join('[REDACTED]') : raw);
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export default {
  createExternalSigner,
  createHttpProvider,
  ExternalSignerHandle,
  EXTERNAL_SIGNER_SECURITY_MODEL,
};
