# Spend Mandate × AP2 — integration guide

How the **authority** layer (`aegis-guardrail-mandate`) and the **evidence**
layer (`aegis-guardrail-ap2`) fit together, and what a merchant has to check
before releasing goods.

Read alongside:

- [`docs/SPEND-MANDATE-SPEC.md`](./SPEND-MANDATE-SPEC.md) — what a mandate is, byte-for-byte.
- [`packages/guardrail-ap2/README.md`](../packages/guardrail-ap2/README.md) — the binding and co-signature.

## 1. The three artifacts

| Artifact | Signed by | Answers | Verified by |
|---|---|---|---|
| **Spend Mandate** | owner | May this agent spend this token, up to this limit, until when? | `verifyMandate` — offline |
| **Payment Authorization** | agent | Is *this* payment inside that authority? | `verifyAuthorization` — offline |
| **AP2 Payment Mandate** | guardrail | Was this decision taken by the guardrail, under which authority? | `verifyCosignature` — offline |

None of them proves the money moved. That is the settlement receipt (§6).

The gap this closes: before the `mandate_digest` binding, an AP2 mandate proved
"the guardrail allowed this payment" but not "the guardrail was authorized to
allow it". An agent could get an ALLOW from a policy that no owner ever
approved, and the evidence would look complete.

## 2. Sequence

```
owner ──sign──► Spend Mandate ─────────────┐
                                           │ digest
agent ──sign──► Payment Authorization ─────┤
                                           ▼
                              guardrail decides (ALLOW + snapshot)
                                           │
                                           ▼
                        AP2 Payment Mandate + cosignature
                        (payload_hash, snapshot_hash, mandate_digest)
                                           │
                                           ▼
merchant verifies all three ──► releases goods ──► relayer settles ──► receipt
```

## 3. Merchant-side verification

Order matters: verify authority before evaluating the payment, and bind the
evidence last. Any failure rejects.

```js
import { verifyMandate, verifyAuthorization } from 'aegis-guardrail-mandate';
import { mandateDigest } from 'aegis-guardrail-mandate';
import { createAp2MandateBuilder } from 'aegis-guardrail-ap2';

// 1. Authority — owner signature over the limits.
const authority = verifyMandate(mandateParam, {
  signature: mandateSignature,
  owner: await smartAccount.owner(),   // read from chain or a pinned trust root
  chainId: 84532,
  acceptedAssets: [USDC],
});
if (!authority.ok) return reject(authority.code);

// 2. Payment — agent signature over one transfer.
const auth = verifyAuthorization({
  mandate: authority.mandate,
  intent,
  signature: intentSignature,
  recipient: MERCHANT_ADDRESS,
  nonceHighWater: highestNonceSeen,
  dailySpent: rolling24hTotal,
});
if (!auth.ok) return reject(auth.code);

// 3. Evidence — the decision was taken under that same authority.
const ap2 = createAp2MandateBuilder({ sign: guardrailSigner, verify: guardrailVerifier });
const evidence = await ap2.verifyCosignature(paymentMandate, {
  snapshot,                          // the snapshot the guardrail produced
  mandateDigest: authority.digest,   // ← the authority binding
});
if (!evidence.ok) return reject(evidence.errors[0]);
```

If the merchant requires the authority binding, it must pass `mandateDigest`.
A mandate produced without it fails this check with
`no mandate digest bound` — that is intentional: opt-in on the producer side,
opt-in on the verifier side, and never a silent pass.

## 4. Producer side

```js
const { decision, snapshot } = await guardrail.evaluatePayment(payment);
if (decision !== 'allow') return deny(decision);

const ap2 = createAp2MandateBuilder({ sign: guardrailSigner, verify: guardrailVerifier });
const paymentMandate = await ap2.toPaymentMandate(snapshot, {
  paymentMandateId,
  merchantOrigin,
  mandateDigest: authority.digest,   // from verifyMandate() on the issuer side
});
```

`mandateDigest` is optional and backward compatible: omit it and the payload is
byte-identical to the previous release, so previously co-signed mandates keep
verifying. Provide it only if you can supply the digest — an incorrect digest
is worse than none, because it falsely narrows the evidence.

## 5. Who rejects what

| Situation | Rejected by | Code / reason |
|---|---|---|
| Mandate not canonical (whitespace, casing, key order) | merchant | `MANDATE_MALFORMED` |
| Mandate signed by anyone but the owner | merchant | `MANDATE_BAD_SIGNATURE` |
| Mandate expired / not yet valid | merchant | `MANDATE_EXPIRED` |
| Payment signed by the owner instead of the agent | merchant | `AUTH_BAD_SIGNATURE` |
| Payment over `maxPerTx` or the remaining daily budget | merchant | `AUTH_OVER_LIMIT` |
| Nonce at or below the high-water mark | merchant | `AUTH_REPLAY` |
| Payment names a different token / session / window | merchant | `AUTH_SCOPE_MISMATCH` |
| Evidence bound to a different mandate | merchant | `mandate digest mismatch` |
| Evidence carries no authority binding | merchant | `no mandate digest bound` |
| Payment over a limit **that the merchant skipped checking** | contract | revert, `AmountExceedsPerTx` |
| Payment that the token refuses (returns `false`) | contract | revert, `TransferFailed` |

The last two rows are the point of the design: a merchant that checks nothing
still cannot be over-charged. It can only be made to wait.

## 6. Settlement receipt

A merchant that needs proof of payment checks the chain, not the documents:

- receipt `status == 1`;
- an `Executed(sessionId, txId, amount)` event with `amount == intent.amount`;
- record `{txHash, blockNumber, sessionId, txId, amount}` — the mandate and the
  authorization are evidence of *intent*, this is evidence of *effect*.

## 7. Honest boundaries

- **SD-JWT/JWS envelope is not produced here.** AP2 uses SD-JWT; the JOSE layer
  belongs to the integrator. `guardrail-ap2` emits payload + signature material.
- **The mandate binding is optional in this release.** Nothing forces a producer
  to include it. If you require it, say so in your acceptance policy — the
  verifier will not invent the check.
- **Nonce and rolling-window state are the caller's.** The verifier checks the
  numbers you hand it. Use the on-chain counters where available; a merchant
  that passes `nonceHighWater: 0` on every request has disabled replay
  protection by configuration.
- **AP2 field names are provisional** (`ap2-v0.2`). The mapping lives in one
  serializer; the binding invariants do not depend on it.
- **Durations are not security.** `issuedAt`/`expiresAt` bound exposure, not
  risk. A one-hour mandate to an agent pointed at an attacker is still a
  one-hour loss.
