/**
 * aegis-guardrail-mandate — reference verifier for the Spend Mandate v1.
 *
 * Normative spec: docs/SPEND-MANDATE-SPEC.md
 *
 * Scope: this package verifies *authority* (owner → agent) and *one payment
 * against that authority*. It does not talk to a chain, does not settle, and
 * does not replace the contract — the contract remains the authority of record.
 *
 * Two digests are involved:
 *   - mandateDigest   (new here)  — owner signs the limits.
 *   - intentDigest    (reused)    — agent signs one payment.
 *
 * The secp256k1 recovery and the intent digest are delegated to
 * aegis-chain-eth so the repo keeps exactly one implementation of each.
 */

import { keccak_256 } from '@noble/hashes/sha3.js';
import { hashIntentDigest, verifyIntentDigest } from 'aegis-chain-eth';

/**
 * Frozen for v1. The project was renamed to Aegis afterwards; changing this
 * string would invalidate every mandate already issued. See spec §6.
 */
export const DOMAIN_STRING = 'NEXUSGENESIS_SPEND_MANDATE_V1';
export const DOMAIN = '0x' + Buffer.from(keccak_256(Buffer.from(DOMAIN_STRING, 'utf8'))).toString('hex');

/** Field order is normative (spec §4.1). */
export const MANDATE_FIELDS = [
  'v',
  'account',
  'sessionId',
  'agentId',
  'agentKey',
  'chainId',
  'asset',
  'maxPerTx',
  'maxDaily',
  'issuedAt',
  'expiresAt',
];

/** Clock skew tolerated for `issuedAt` (spec §8.1 M5). */
export const ISSUED_AT_SKEW_MS = 60_000;

const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const BYTES32_RE = /^0x[0-9a-f]{64}$/;
const UINT_STRING_RE = /^(0|[1-9][0-9]*)$/;

export class MandateError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'MandateError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new MandateError(code, message);
}

function requireObject(value, what) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('MANDATE_MALFORMED', `${what} must be a JSON object`);
  }
}

function requireUint(value, field) {
  if (!Number.isInteger(value) || value < 0) {
    fail('MANDATE_MALFORMED', `${field} must be a non-negative integer`);
  }
}

function requireUintString(value, field) {
  if (typeof value !== 'string' || !UINT_STRING_RE.test(value)) {
    fail('MANDATE_MALFORMED', `${field} must be a decimal string without sign, exponent or leading zeros`);
  }
}

function requireAddress(value, field) {
  if (typeof value !== 'string' || !ADDRESS_RE.test(value)) {
    fail('MANDATE_MALFORMED', `${field} must be 0x + 40 lowercase hex chars`);
  }
}

function lower(value) {
  return typeof value === 'string' ? value.toLowerCase() : value;
}

function toBigInt(value) {
  return typeof value === 'bigint' ? value : BigInt(String(value).trim());
}

/**
 * Serialize a mandate to its canonical bytes (spec §5).
 *
 * Canonical means: fixed key order, no whitespace, lowercase hex, integers as
 * bare JSON numbers, limit fields as decimal strings. Anything else throws
 * MANDATE_MALFORMED — the verifier never "repairs" an input.
 */
export function canonicalizeMandate(mandate) {
  requireObject(mandate, 'mandate');

  const keys = Object.keys(mandate);
  if (keys.length !== MANDATE_FIELDS.length || keys.some((k, i) => k !== MANDATE_FIELDS[i])) {
    fail('MANDATE_MALFORMED', `fields must be exactly, in order: ${MANDATE_FIELDS.join(', ')}`);
  }

  if (mandate.v !== 1) fail('MANDATE_MALFORMED', 'v must be 1');
  requireAddress(mandate.account, 'account');
  if (!BYTES32_RE.test(mandate.sessionId)) fail('MANDATE_MALFORMED', 'sessionId must be 0x + 64 lowercase hex chars');
  if (typeof mandate.agentId !== 'string' || mandate.agentId.length === 0) {
    fail('MANDATE_MALFORMED', 'agentId must be a non-empty string');
  }
  requireAddress(mandate.agentKey, 'agentKey');
  requireUint(mandate.chainId, 'chainId');
  requireAddress(mandate.asset, 'asset');
  requireUintString(mandate.maxPerTx, 'maxPerTx');
  requireUintString(mandate.maxDaily, 'maxDaily');
  requireUint(mandate.issuedAt, 'issuedAt');
  requireUint(mandate.expiresAt, 'expiresAt');
  if (mandate.expiresAt <= mandate.issuedAt) fail('MANDATE_MALFORMED', 'expiresAt must be greater than issuedAt');
  if (toBigInt(mandate.maxPerTx) > toBigInt(mandate.maxDaily)) {
    fail('MANDATE_MALFORMED', 'maxPerTx must not exceed maxDaily');
  }

  const encode = (field) => {
    const value = mandate[field];
    if (MANDATE_FIELDS.includes(field)) {
      if (field === 'v' || field === 'chainId' || field === 'issuedAt' || field === 'expiresAt') {
        return String(value);
      }
      return JSON.stringify(value);
    }
    fail('MANDATE_MALFORMED', `unknown field: ${field}`);
  };

  return '{' + MANDATE_FIELDS.map((f) => JSON.stringify(f) + ':' + encode(f)).join(',') + '}';
}

/**
 * mandateDigest = keccak256(DOMAIN ‖ keccak256(utf8(canonicalJson)))  (spec §6)
 *
 * @param {string|Buffer} canonical - canonical JSON bytes
 * @returns {string} 0x + 64 hex
 */
export function mandateDigest(canonical) {
  const bytes = Buffer.isBuffer(canonical) ? canonical : Buffer.from(String(canonical), 'utf8');
  const bodyHash = Buffer.from(keccak_256(bytes));
  const domain = Buffer.from(DOMAIN.slice(2), 'hex');
  return '0x' + Buffer.from(keccak_256(Buffer.concat([domain, bodyHash]))).toString('hex');
}

function toRawText(input) {
  if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    return Buffer.from(input).toString('utf8');
  }
  if (typeof input !== 'string') fail('MANDATE_MALFORMED', 'mandate must be a string or bytes');
  // A mandate travels as base64url over the wire (spec §11); raw JSON is
  // accepted too so tests and logs can be replayed verbatim.
  if (input.startsWith('{')) return input;
  try {
    return Buffer.from(input.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch {
    fail('MANDATE_MALFORMED', 'mandate is neither raw canonical JSON nor base64url');
  }
}

function rejected(code, reason) {
  return { ok: false, code, reason, mandate: null, canonical: null, digest: null };
}

/**
 * Verify a mandate byte-for-byte, then verify its owner signature and scope.
 *
 * @param {string|Buffer} input - canonical JSON or base64url-encoded JSON
 * @param {object} opts
 * @param {string} opts.signature - 65-byte r‖s‖v, v ∈ {27,28}
 * @param {string} opts.owner - SmartAccount.owner(), or a pre-shared trust root
 * @param {number} [opts.now] - ms since epoch; injectable for tests
 * @param {number} [opts.chainId] - merchant's settlement chain
 * @param {string[]} [opts.acceptedAssets] - token addresses the merchant accepts
 * @param {boolean} [opts.revoked] - result of an on-chain reconciliation, if done
 * @returns {{ok: boolean, code: string|null, reason: string|null, mandate: object|null, canonical: string|null, digest: string|null}}
 */
export function verifyMandate(input, opts = {}) {
  if (!opts.owner || typeof opts.owner !== 'string') {
    throw new TypeError('verifyMandate requires opts.owner (read SmartAccount.owner())');
  }
  if (!opts.signature || typeof opts.signature !== 'string') {
    throw new TypeError('verifyMandate requires opts.signature');
  }

  let mandate;
  let canonical;
  let digest;
  try {
    const raw = toRawText(input);
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      fail('MANDATE_MALFORMED', `not valid JSON: ${err.message}`);
    }
    mandate = parsed;
    canonical = canonicalizeMandate(mandate);
    // Re-serialization must reproduce the input exactly: this single check
    // rejects whitespace, key reordering, duplicates, checksum casing,
    // exponent numbers, escaped non-ASCII and trailing newlines at once.
    if (canonical !== raw) fail('MANDATE_MALFORMED', 'input is not canonical (spec §5)');
    digest = mandateDigest(canonical);
  } catch (err) {
    return rejected(err.code || 'MANDATE_MALFORMED', err.message);
  }

  if (!verifyIntentDigest(opts.owner, digest, opts.signature)) {
    return rejected('MANDATE_BAD_SIGNATURE', 'recovered signer is not the owner, or the signature is high-s');
  }

  const now = opts.now === undefined ? Date.now() : opts.now;
  if (mandate.issuedAt > now + ISSUED_AT_SKEW_MS) {
    return rejected('MANDATE_EXPIRED', 'issuedAt is in the future beyond the allowed skew');
  }
  if (mandate.expiresAt <= now) {
    return rejected('MANDATE_EXPIRED', 'mandate has expired');
  }
  if (opts.chainId !== undefined && mandate.chainId !== opts.chainId) {
    return rejected('MANDATE_WRONG_CHAIN', `chainId ${mandate.chainId} != ${opts.chainId}`);
  }
  if (Array.isArray(opts.acceptedAssets)) {
    const accepted = opts.acceptedAssets.map(lower);
    if (!accepted.includes(lower(mandate.asset))) {
      return rejected('MANDATE_UNSUPPORTED_ASSET', `asset ${mandate.asset} is not accepted`);
    }
  }
  if (opts.revoked === true) {
    return rejected('MANDATE_REVOKED', 'session is revoked on-chain');
  }

  return { ok: true, code: null, reason: null, mandate, canonical, digest };
}

function authRejected(code, reason) {
  return { ok: false, code, reason, digest: null };
}

/**
 * Verify one payment authorization against a verified mandate (spec §8.2).
 *
 * Stateful checks are left to the caller: pass the highest nonce already
 * accepted for the session and the rolling 24 h spend. Prefer the on-chain
 * counters when they are available.
 *
 * @param {object} args
 * @param {object} args.mandate - a mandate returned by verifyMandate
 * @param {object} args.intent - canonical intent payload (see §7)
 * @param {string} args.signature - agent signature over the intent digest
 * @param {number|bigint} [args.nonceHighWater] - highest accepted nonce
 * @param {number|bigint} [args.dailySpent] - rolling 24 h total already accepted
 * @param {string} [args.recipient] - the merchant's receiving address
 * @returns {{ok: boolean, code: string|null, reason: string|null, digest: string|null}}
 */
export function verifyAuthorization(args = {}) {
  const { mandate, intent, signature, recipient } = args;
  requireObject(mandate, 'mandate');
  requireObject(intent, 'intent');
  if (!signature || typeof signature !== 'string') {
    throw new TypeError('verifyAuthorization requires args.signature');
  }

  let digest;
  try {
    // v2: the intent signature is EIP-712 typed data bound to the mandate's
    // chain + Smart Account, exactly like SmartAccount.hashIntent on-chain.
    digest = hashIntentDigest(intent, {
      chainId: mandate.chainId,
      verifyingContract: mandate.account,
    });
  } catch (err) {
    return authRejected('AUTH_SCOPE_MISMATCH', `intent is not signable: ${err.message}`);
  }

  // A1 — the payment must be signed by the key the mandate names.
  if (!verifyIntentDigest(mandate.agentKey, digest, signature)) {
    return authRejected('AUTH_BAD_SIGNATURE', 'recovered agent key does not match mandate.agentKey');
  }

  // A2 — same session.
  if (lower(intent.sessionId) !== lower(mandate.sessionId)) {
    return authRejected('AUTH_SCOPE_MISMATCH', 'sessionId does not match the mandate');
  }

  // A3 — the token being moved is the token the mandate authorized.
  if (lower(intent.contract) !== lower(mandate.asset)) {
    return authRejected('AUTH_SCOPE_MISMATCH', 'intent.contract does not match mandate.asset');
  }

  // A4 — per-transaction ceiling.
  let amount;
  try {
    amount = toBigInt(intent.amount);
  } catch {
    return authRejected('AUTH_SCOPE_MISMATCH', 'intent.amount is not an integer');
  }
  if (amount <= 0n) return authRejected('AUTH_OVER_LIMIT', 'amount must be positive');
  if (amount > toBigInt(mandate.maxPerTx)) {
    return authRejected('AUTH_OVER_LIMIT', 'amount exceeds maxPerTx');
  }

  // A5 — paying the intended merchant.
  if (recipient !== undefined && lower(intent.recipient) !== lower(recipient)) {
    return authRejected('AUTH_SCOPE_MISMATCH', 'recipient is not the merchant address');
  }

  // A6 — same validity window as the mandate.
  if (Number(intent.sessionIssuedAt) !== mandate.issuedAt || Number(intent.sessionExpiresAt) !== mandate.expiresAt) {
    return authRejected('AUTH_SCOPE_MISMATCH', 'session window does not match the mandate');
  }

  // A7 — strictly increasing nonce.
  if (args.nonceHighWater !== undefined && toBigInt(intent.nonce) <= toBigInt(args.nonceHighWater)) {
    return authRejected('AUTH_REPLAY', `nonce ${intent.nonce} is not greater than ${args.nonceHighWater}`);
  }

  // A8 — rolling 24 h ceiling.
  if (args.dailySpent !== undefined) {
    const spent = toBigInt(args.dailySpent);
    if (spent + amount > toBigInt(mandate.maxDaily)) {
      return authRejected('AUTH_OVER_LIMIT', 'amount would exceed maxDaily');
    }
  }

  return { ok: true, code: null, reason: null, digest };
}
