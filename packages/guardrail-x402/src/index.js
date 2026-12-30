/**
 * aegis-guardrail-x402 — x402 payment guardrail middleware (prototype)
 *
 * Positioning (docs/strategy/PRODUCT-POSITIONING-v0.2.md): the guardrail layer
 * that makes x402 rails safe to use. This package does NOT implement x402 —
 * it sits in front of an x402 payment flow and answers one question:
 *
 *   "May this agent move THIS amount to THIS recipient, right now?"
 *
 * Decision path (all policy logic delegated to aegis-vault, fail-closed):
 *   1. checkSpendAllowedTiered()  → allow / hold (timelock) / approval-required / deny
 *   2. On allow: build a canonical authorization snapshot and hand it to the
 *      caller-supplied signer (session key, PQC op key, or remote signer —
 *      the guardrail is signer-agnostic).
 *   3. The signed snapshot is what travels with the payment as evidence for
 *      audit chains, AP2-style mandates and future insurance data feeds.
 *
 * Stage 1 prototype scope: evaluatePayment() + a fetch-style wrapper.
 * Wiring into specific x402 client libraries is intentionally left to the
 * integrator — the decision core is the deliverable, not HTTP plumbing.
 */
import crypto from 'node:crypto';
import { checkSpendAllowedTiered, TIER_MODES } from 'aegis-vault';

export const GUARDRAIL_VERSION = 1;

export const DECISIONS = {
  ALLOW: 'allow',
  HOLD: 'hold',                        // medium tier: timelock window before execution
  APPROVAL_REQUIRED: 'approval-required', // large tier: human sign-off
  DENY: 'deny'
};

/**
 * P0-4: atomic daily-cap ledger used when the caller does not inject one.
 *
 * `spentToday()` alone is check-then-act: N concurrent payments all read the
 * same total and all pass the ceiling. The ledger adds an ATOMIC reservation
 * step — in-flight payments count against maxDaily immediately, are visible to
 * concurrent evaluations, and expire after `ttlMs` (a still-pending payment
 * counts as spent: fail-safe). The default implementation is per-process;
 * multi-instance deployments must inject a shared ledger implementing:
 *   { pending(agentId) → amountLike,
 *     reserve(agentId, amount, { maxDaily, spentToday }) → { reserved, reason? },
 *     release(agentId, amount) → void }
 * @param {object} [options]
 * @param {number} [options.ttlMs=300000] reservation lifetime
 */
export function createInMemorySpendLedger({ ttlMs = 300_000 } = {}) {
  const entries = new Map(); // agentId -> [{ amount: bigint, expiresAt }]

  const prune = (agentId) => {
    const list = entries.get(agentId);
    if (!list) return [];
    const now = Date.now();
    const live = list.filter((e) => e.expiresAt > now);
    if (live.length > 0) entries.set(agentId, live);
    else entries.delete(agentId);
    return live;
  };

  return {
    async pending(agentId) {
      return prune(agentId).reduce((sum, e) => sum + e.amount, 0n).toString();
    },
    // The body runs synchronously before the returned promise is created, so
    // check-and-set is atomic within a single event-loop turn.
    async reserve(agentId, amount, { maxDaily, spentToday = '0' } = {}) {
      const a = BigInt(String(amount));
      const max = BigInt(String(maxDaily ?? 0));
      const base = BigInt(String(spentToday ?? 0));
      const list = prune(agentId);
      const held = list.reduce((sum, e) => sum + e.amount, 0n);
      if (max > 0n && base + held + a > max) {
        return {
          reserved: false,
          reason: `daily cap: ${base + held + a} > maxDaily ${max} (in-flight reservations counted)`,
        };
      }
      list.push({ amount: a, expiresAt: Date.now() + ttlMs });
      entries.set(agentId, list);
      return { reserved: true };
    },
    async release(agentId, amount) {
      const list = entries.get(agentId);
      if (!list) return;
      const a = BigInt(String(amount));
      const i = list.findIndex((e) => e.amount === a);
      if (i >= 0) list.splice(i, 1);
      if (list.length === 0) entries.delete(agentId);
    },
  };
}

/**
 * D6: single-use nonce registry backing verifySnapshot() replay protection.
 *
 * A signed authorization snapshot is self-contained evidence, so anyone who
 * observes one can replay it until the VERIFIER records it. This registry is
 * that record: `consume(nonce, expiresAt)` is atomic (check-and-set inside one
 * event-loop turn) and returns false on replay. Entries expire with the
 * snapshot's own `expiresAt`.
 *
 * The default implementation is per-process; a multi-instance verifier must
 * inject a shared (e.g. Redis-backed) store exposing the same
 * `{ consume, has }` shape.
 *
 * @param {object} [options]
 * @param {number} [options.ttlMs=300000] fallback lifetime when `expiresAt`
 *   is absent or already past.
 */
export function createInMemoryNonceRegistry({ ttlMs = 300_000 } = {}) {
  const seen = new Map(); // nonce -> expiresAt (ms)

  const prune = (now) => {
    for (const [nonce, exp] of seen) if (exp <= now) seen.delete(nonce);
  };

  return {
    async consume(nonce, expiresAt) {
      const now = Date.now();
      prune(now);
      if (seen.has(String(nonce))) return false;
      const exp = typeof expiresAt === 'number' && expiresAt > now ? expiresAt : now + ttlMs;
      seen.set(String(nonce), exp);
      return true;
    },
    async has(nonce) {
      prune(Date.now());
      return seen.has(String(nonce));
    },
  };
}

function normalizeAllowedSet(value) {
  if (!Array.isArray(value)) return null;
  return new Set(value.map((v) => String(v).trim().toLowerCase()));
}

/**
 * P0-3: recipient / asset / chain scoping.
 *
 * A configured list — including an EMPTY one — is enforced fail-closed
 * (empty = deny-all). An absent list leaves that dimension unscoped for
 * backwards compatibility, and the fact is flagged on the snapshot as
 * `policyScoped: false` so downstream audit tools can see the legacy shape.
 */
function checkScoping(config, { payTo, asset, chain }) {
  const recipients = normalizeAllowedSet(config.allowedRecipients);
  const assets = normalizeAllowedSet(config.allowedAssets);
  const chains = normalizeAllowedSet(config.allowedChains);
  const scoped = !!(recipients || assets || chains);
  if (recipients && !recipients.has(payTo.trim().toLowerCase())) {
    return { denied: true, scoped, reason: `payTo ${payTo} is not in allowedRecipients (fail-closed)` };
  }
  if (assets && !assets.has(asset.trim().toLowerCase())) {
    return { denied: true, scoped, reason: `asset ${asset} is not in allowedAssets (fail-closed)` };
  }
  if (chains && !chains.has(String(chain ?? '').trim().toLowerCase())) {
    return { denied: true, scoped, reason: `chain ${chain ?? '(none)'} is not in allowedChains (fail-closed)` };
  }
  return { denied: false, scoped };
}

function canonicalize(obj) {
  // Deterministic JSON: stable key order → the signed preimage is reproducible
  // across processes and verifiable without our JSON implementation quirks.
  // undefined-valued keys are omitted (standard JSON semantics), so
  // `signature` never leaks into signed preimages.
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalize).join(',')}]`;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`;
}

// ─── P0-2: bind an authorization snapshot to the actual settlement ────────
//
// A signed snapshot only proves "the guardrail allowed THIS payment at some
// point". It says nothing about the settlement request a resource server or
// relayer actually executes. These helpers compare every security-relevant
// field before money can move; any mismatch is fail-closed.

function atomicAmount(value, label) {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new TypeError(`${label} must be non-negative`);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(`${label} must be a non-negative integer in atomic units (floats are rejected)`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) return BigInt(value);
  throw new TypeError(`${label} must be an integer string, safe integer, or bigint in atomic units`);
}

function compareBindingFields(snapshot, candidate) {
  const errors = [];
  try {
    const expected = atomicAmount(snapshot.amount, 'snapshot.amount');
    const actual = atomicAmount(candidate.amount, 'amount');
    if (actual !== expected) {
      errors.push(`amount "${candidate.amount}" does not match snapshot.amount "${snapshot.amount}"`);
    }
  } catch (err) {
    errors.push(`amount invalid: ${err.message}`);
  }
  if (candidate.asset !== snapshot.asset) {
    errors.push(`asset "${candidate.asset}" does not match snapshot.asset "${snapshot.asset}"`);
  }
  if (candidate.payTo !== snapshot.payTo) {
    errors.push(`payTo "${candidate.payTo}" does not match snapshot.payTo "${snapshot.payTo}"`);
  }
  if ((candidate.chain ?? null) !== (snapshot.chain ?? null)) {
    errors.push(`chain "${candidate.chain ?? null}" does not match snapshot.chain "${snapshot.chain ?? null}"`);
  }
  if ((candidate.purpose ?? null) !== (snapshot.purpose ?? null)) {
    errors.push(`purpose "${candidate.purpose ?? null}" does not match snapshot.purpose "${snapshot.purpose ?? null}"`);
  }
  if ((candidate.requestId ?? null) !== (snapshot.requestId ?? null)) {
    errors.push(`requestId "${candidate.requestId ?? null}" does not match snapshot.requestId "${snapshot.requestId ?? null}"`);
  }
  return errors;
}

function settlementBindingErrors(snapshot, settlement) {
  const errors = compareBindingFields(snapshot, settlement);
  if (settlement.agentId !== snapshot.agentId) {
    errors.push(`agentId "${settlement.agentId}" does not match snapshot.agentId "${snapshot.agentId}"`);
  }
  if (settlement.nonce !== snapshot.nonce) {
    errors.push(`nonce "${settlement.nonce}" does not match snapshot.nonce "${snapshot.nonce}"`);
  }
  if (settlement.expiresAt !== undefined && Number(settlement.expiresAt) !== Number(snapshot.expiresAt)) {
    errors.push(`expiresAt "${settlement.expiresAt}" does not match snapshot.expiresAt "${snapshot.expiresAt}"`);
  }
  return errors;
}

/**
 * Create an x402 payment guardrail.
 *
 * @param {object} options
 * @param {string} options.agentId agent whose spending is being gated
 * @param {object|function} options.policy spend config
 *   ({ type:'limit', maxPerTx, maxDaily, tierThresholds }) or an async
 *   `getPolicy(agentId)` provider for dynamic policy lookups.
 * @param {function} [options.spentToday] async/async-safe `() => string|number`
 *   returning the amount already spent today (defaults to 0).
 * @param {object} [options.spendLedger] atomic daily-cap reservation ledger
 *   ({ pending, reserve, release }, see createInMemorySpendLedger). Defaults to
 *   a per-process in-memory ledger; inject a shared one for multi-instance.
 * @param {function} options.sign `async (preimageString) => signature`
 *   signer-agnostic: session key, PQC op key, remote signer, KMS…
 * @param {number} [options.snapshotTtlMs=300000] snapshot validity (5 min).
 * @returns {{ evaluatePayment: Function, agentId: string }}
 */
export function createX402Guardrail(options = {}) {
  const { agentId, policy, spentToday, sign, snapshotTtlMs = 300_000, spendLedger } = options;
  const ledger = spendLedger || createInMemorySpendLedger({ ttlMs: snapshotTtlMs });
  if (!agentId || typeof agentId !== 'string') {
    throw new TypeError('agentId is required');
  }
  if (typeof sign !== 'function') {
    throw new TypeError('sign(preimage) callback is required — a guardrail that cannot sign cannot produce evidence');
  }

  async function resolvePolicy() {
    const p = typeof policy === 'function' ? await policy(agentId) : policy;
    if (!p || typeof p !== 'object') {
      // fail-closed: no policy = no autonomous spending
      return { type: 'require-approval' };
    }
    return p;
  }

  /**
   * Evaluate a prospective x402 payment.
   * @param {object} payment
   * @param {string|number|bigint} payment.amount smallest-unit amount
   * @param {string} payment.payTo recipient
   * @param {string} payment.asset asset identifier (e.g. 'USDC', 'ETH')
   * @param {string} [payment.chain] chain/network identifier
   * @param {string} [payment.purpose] free-text purpose for the audit trail
   * @param {string} [payment.requestId] caller correlation id (x402 request)
   * @returns {Promise<object>} { decision, tier?, reason?, snapshot?, signature? }
   */
  async function evaluatePayment(payment) {
    if (!payment || typeof payment !== 'object') {
      return { decision: DECISIONS.DENY, reason: 'malformed payment (fail-closed)' };
    }
    const { amount, payTo, asset, chain, purpose, requestId } = payment;
    if (payTo == null || typeof payTo !== 'string' || payTo.length === 0) {
      return { decision: DECISIONS.DENY, reason: 'payTo required — unaddressed value transfer cannot be authorized' };
    }
    if (asset == null || typeof asset !== 'string' || asset.length === 0) {
      return { decision: DECISIONS.DENY, reason: 'asset required' };
    }

    const spendConfig = await resolvePolicy();

    // P0-3: scope the payment to the recipients / assets / chains the human
    // allowed. A configured list (even empty) is enforced fail-closed.
    const scoping = checkScoping(spendConfig, { payTo, asset, chain });
    if (scoping.denied) {
      return { decision: DECISIONS.DENY, reason: scoping.reason, policyScoped: scoping.scoped };
    }

    let spent = '0';
    if (typeof spentToday === 'function') {
      spent = await spentToday(agentId);
    }

    // P0-4: in-flight reservations count as already spent, so concurrent
    // evaluations cannot collectively exceed maxDaily (check-then-act fix).
    let pending = '0';
    try {
      if (typeof ledger.pending === 'function') pending = await ledger.pending(agentId);
    } catch (err) {
      return { decision: DECISIONS.DENY, reason: `spend ledger unavailable: ${err.message} (fail-closed)` };
    }
    let totalSpent;
    try {
      totalSpent = (BigInt(String(spent ?? 0)) + BigInt(String(pending ?? 0))).toString();
    } catch {
      return { decision: DECISIONS.DENY, reason: 'invalid spend totals (fail-closed)' };
    }

    const verdict = checkSpendAllowedTiered(spendConfig, { amount, spentToday: totalSpent });

    if (!verdict.allowed && verdict.requiresApproval) {
      return {
        decision: DECISIONS.APPROVAL_REQUIRED,
        tier: verdict.tier,
        reason: verdict.reason || 'requires human approval'
      };
    }
    if (!verdict.allowed) {
      return { decision: DECISIONS.DENY, tier: verdict.tier, reason: verdict.reason || 'policy denies this spend' };
    }
    if (verdict.tier === TIER_MODES.MEDIUM_TIMELOCK) {
      // Medium tier: permitted in principle, but not executable until the
      // timelock window elapses (and revocable by the human meanwhile).
      return {
        decision: DECISIONS.HOLD,
        tier: verdict.tier,
        reason: 'time-locked: revocable window before execution',
        revocable: true,
        scheduledAt: verdict.scheduledAt,
        timelockMs: verdict.timelockMs
      };
    }

    // P0-4: atomically reserve the amount against the daily cap BEFORE
    // producing evidence. A denied reservation means another (concurrent)
    // evaluation already consumed the headroom — fail closed.
    let reservation = null;
    if (spendConfig.type === 'limit') {
      try {
        reservation = await ledger.reserve(agentId, amount, {
          maxDaily: spendConfig.maxDaily,
          spentToday: spent,
        });
      } catch (err) {
        return { decision: DECISIONS.DENY, reason: `spend reservation failed: ${err.message} (fail-closed)` };
      }
      if (!reservation || reservation.reserved === false) {
        return {
          decision: DECISIONS.DENY,
          tier: verdict.tier,
          reason: reservation?.reason || 'daily-cap reservation denied (fail-closed)',
        };
      }
    }

    // Small-auto (or unlimited): build the signed authorization snapshot.
    // The snapshot is SELF-CONTAINED evidence: signature embedded as a field
    // (excluded from the signed preimage), while also returned at top level
    // for callers that prefer the pair form.
    const at = Date.now();
    const snapshot = {
      v: GUARDRAIL_VERSION,
      kind: 'x402.payment.authorization',
      agentId,
      amount: String(amount),
      asset,
      payTo,
      chain: chain ?? null,
      purpose: purpose ?? null,
      requestId: requestId ?? null,
      tier: verdict.tier,
      decision: DECISIONS.ALLOW,
      policyScoped: scoping.scoped,
      nonce: crypto.randomUUID(),
      at,
      expiresAt: at + snapshotTtlMs
    };
    const preimage = canonicalize({ ...snapshot, signature: undefined });
    let signature;
    try {
      signature = await sign(preimage);
    } catch (err) {
      // Evidence production failed — give the daily headroom back.
      if (reservation?.reserved) {
        try { await ledger.release(agentId, amount); } catch { /* expiration will reclaim it */ }
      }
      throw err;
    }
    snapshot.signature = signature;

    return {
      decision: DECISIONS.ALLOW,
      tier: verdict.tier,
      snapshot,
      signature,
      snapshotPreimage: preimage
    };
  }

  return { agentId, evaluatePayment };
}

/**
 * Convenience wrapper for fetch-style x402 clients: evaluate first, and only
 * attach the signed snapshot to the payment when the guardrail allows it.
 *
 * @param {object} guardrail createX402Guardrail() output
 * @param {Function} doPayment `(payment) => Promise<response>` — performs the
 *   actual x402 payment once authorized.
 * @returns {Function} `(payment) => Promise<{ response?, evaluation? }>`
 */
export function withGuardrail(guardrail, doPayment) {
  if (typeof doPayment !== 'function') {
    throw new TypeError('doPayment(payment) callback is required');
  }
  return async function guardedPayment(payment) {
    const evaluation = await guardrail.evaluatePayment(payment);
    if (evaluation.decision !== DECISIONS.ALLOW) {
      return { allowed: false, evaluation };
    }
    // P0-2: the payment object can be mutated while evaluatePayment() awaits
    // an async signer. Re-check it against the authorized snapshot before it
    // is handed to doPayment — a mismatch must never reach settlement.
    const mismatches = compareBindingFields(evaluation.snapshot, payment ?? {});
    if (mismatches.length > 0) {
      return {
        allowed: false,
        evaluation,
        reason: `payment does not match authorization snapshot: ${mismatches.join('; ')} (fail-closed)`
      };
    }
    const response = await doPayment({ ...payment, authorization: evaluation.snapshot, signature: evaluation.signature });
    return { allowed: true, evaluation, response };
  };
}

/**
 * D6: verify a signed x402 authorization snapshot (verifier side).
 *
 * evaluatePayment() proves "this agent was allowed to pay"; this is the
 * counterpart a resource server / audit chain runs before HONOURING the
 * snapshot. Fail-closed checks, in order:
 *   1. shape, decision === allow, signature present
 *   2. not expired (`expiresAt > now`)
 *   3. signature covers the canonical preimage (incl. amount/payTo/expiresAt)
 *   4. the nonce has never been consumed → replay denied
 *
 * Signature verification is verifier-supplied (`verify(preimage, signature)`),
 * mirroring the signer-agnostic design (HMAC, PQC op key, secp256k1, KMS…).
 * Nonce consumption happens AFTER the signature check so an attacker cannot
 * burn a legitimate nonce with a forged snapshot (DoS).
 *
 * @param {object} snapshot snapshot returned by evaluatePayment()
 * @param {object} options
 * @param {function} options.verify `async (preimageString, signature) => boolean`
 * @param {object} [options.nonceRegistry] `{ consume, has }` store — REQUIRED
 *   unless `consumeNonce: false`; an absent registry fails closed
 * @param {boolean} [options.consumeNonce=true] consume the nonce (replay-proof)
 *   or only validate (audit re-validation of the same evidence)
 * @param {number} [options.now=Date.now()] injectable clock
 * @returns {Promise<{valid: boolean, reason?: string, snapshot?: object, preimage?: string}>}
 */
export async function verifySnapshot(snapshot, options = {}) {
  const { verify, nonceRegistry, consumeNonce = true, now = Date.now() } = options;
  if (typeof verify !== 'function') {
    throw new TypeError('verify(preimage, signature) callback is required');
  }
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    return { valid: false, reason: 'malformed snapshot' };
  }
  if (snapshot.decision !== DECISIONS.ALLOW) {
    return { valid: false, reason: `snapshot decision is ${snapshot.decision ?? '(none)'}, not allow` };
  }
  if (typeof snapshot.signature !== 'string' || snapshot.signature.length === 0) {
    return { valid: false, reason: 'snapshot signature missing' };
  }
  if (typeof snapshot.expiresAt !== 'number' || snapshot.expiresAt <= now) {
    return { valid: false, reason: 'snapshot expired (fail-closed)' };
  }

  const preimage = canonicalize({ ...snapshot, signature: undefined });
  let ok;
  try {
    ok = await verify(preimage, snapshot.signature);
  } catch (err) {
    return { valid: false, reason: `signature verification error: ${err.message} (fail-closed)` };
  }
  if (!ok) return { valid: false, reason: 'invalid snapshot signature' };

  if (consumeNonce) {
    if (typeof snapshot.nonce !== 'string' || snapshot.nonce.length === 0) {
      return { valid: false, reason: 'snapshot nonce missing (replay protection)' };
    }
    if (!nonceRegistry || typeof nonceRegistry.consume !== 'function') {
      return { valid: false, reason: 'nonce registry required for replay protection (fail-closed)' };
    }
    let fresh;
    try {
      fresh = await nonceRegistry.consume(snapshot.nonce, snapshot.expiresAt);
    } catch (err) {
      return { valid: false, reason: `nonce registry error: ${err.message} (fail-closed)` };
    }
    if (!fresh) {
      return { valid: false, reason: `snapshot nonce ${snapshot.nonce} already consumed (replay denied)` };
    }
  }

  return { valid: true, snapshot, preimage };
}

/**
 * P0-2: verify that an actual settlement request matches the signed x402
 * authorization snapshot, field by field.
 *
 * This is the entry a resource server / relayer / audit chain must call before
 * honouring a snapshot. It checks:
 *   - snapshot validity (decision, expiry, signature) WITHOUT consuming the
 *     nonce first, so a malformed settlement cannot burn a legitimate nonce;
 *   - every settlement field bound to the authorization (agentId, amount,
 *     asset, payTo, chain, purpose, requestId, nonce, optional expiresAt);
 *   - replay protection via the nonce registry, consumed only AFTER all field
 *     checks pass.
 *
 * Fail-closed: any missing or mismatched field returns {valid:false, reason}.
 *
 * @param {object} snapshot snapshot returned by evaluatePayment()
 * @param {object} settlement actual settlement request fields
 * @param {object} options
 * @param {function} options.verify `async (preimageString, signature) => boolean`
 * @param {object} [options.nonceRegistry] `{ consume, has }` shared replay store
 * @param {boolean} [options.consumeNonce=true] consume the nonce on success
 * @param {number} [options.now=Date.now()] injectable clock
 * @returns {Promise<{valid:boolean, reason?:string, snapshot?:object, preimage?:string, settlement?:object}>}
 */
export async function verifySettlement(snapshot, settlement, options = {}) {
  const { verify, nonceRegistry, consumeNonce = true, now = Date.now() } = options;
  if (typeof verify !== 'function') {
    throw new TypeError('verify(preimage, signature) callback is required');
  }
  if (!settlement || typeof settlement !== 'object' || Array.isArray(settlement)) {
    return { valid: false, reason: 'malformed settlement' };
  }

  // Validate snapshot signature/expiry/decision without consuming the nonce.
  const snapshotResult = await verifySnapshot(snapshot, {
    verify,
    nonceRegistry,
    consumeNonce: false,
    now
  });
  if (!snapshotResult.valid) {
    return { valid: false, reason: `snapshot invalid: ${snapshotResult.reason}` };
  }

  const mismatches = settlementBindingErrors(snapshot, settlement);
  if (mismatches.length > 0) {
    return {
      valid: false,
      reason: `settlement does not match authorization snapshot: ${mismatches.join('; ')}`
    };
  }

  if (consumeNonce) {
    if (typeof nonceRegistry !== 'object' || nonceRegistry === null || typeof nonceRegistry.consume !== 'function') {
      return { valid: false, reason: 'nonce registry required for replay protection (fail-closed)' };
    }
    let fresh;
    try {
      fresh = await nonceRegistry.consume(snapshot.nonce, snapshot.expiresAt);
    } catch (err) {
      return { valid: false, reason: `nonce registry error: ${err.message} (fail-closed)` };
    }
    if (!fresh) {
      return { valid: false, reason: `snapshot nonce ${snapshot.nonce} already consumed (replay denied)` };
    }
  }

  return { valid: true, snapshot, settlement, preimage: snapshotResult.preimage };
}

export default {
  GUARDRAIL_VERSION,
  DECISIONS,
  createX402Guardrail,
  createInMemorySpendLedger,
  createInMemoryNonceRegistry,
  verifySnapshot,
  verifySettlement,
  withGuardrail
};
