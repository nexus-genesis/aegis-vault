# aegis-guardrail-mandate

Reference verifier for the **Spend Mandate v1** — an owner-issued, offline-verifiable statement of what an agent is allowed to spend.

Normative specification: [`docs/SPEND-MANDATE-SPEC.md`](../../docs/SPEND-MANDATE-SPEC.md).

A merchant uses this package to answer two questions **without contacting the issuer's server**:

1. Is this agent authorized to spend this token, up to this limit, in this window? (`verifyMandate`)
2. Does this specific payment fall inside that authority? (`verifyAuthorization`)

Whether the money actually moved is still answered by the chain, not by this package.

## Install

```bash
npm install aegis-guardrail-mandate
```

Node 18+. Two dependencies, both pure JS and zero-dependency: `@noble/hashes` (keccak) and `aegis-chain-eth` (secp256k1 recovery and the intent digest). The verifier deliberately does **not** re-implement signature recovery, so the repo keeps one keccak/secp256k1 path.

## Use

```js
import { verifyMandate, verifyAuthorization } from 'aegis-guardrail-mandate';

const mandate = verifyMandate(mandateParam, {
  signature,                      // 65-byte r‖s‖v, v ∈ {27,28}
  owner: await account.owner(),   // read from the SmartAccount, not from the mandate
  now: Date.now(),
  chainId: 84532,
  acceptedAssets: [USDC_ADDRESS],
  revoked: false,                 // optional on-chain reconciliation
});

if (!mandate.ok) {
  // mandate.code is one of MANDATE_* from spec §12
  return reject(mandate.code);
}

const auth = verifyAuthorization({
  mandate: mandate.mandate,
  intent,                          // canonical intent payload, spec §7
  signature: intentSignature,
  recipient: MERCHANT_ADDRESS,
  nonceHighWater: highestNonceSeen,
  dailySpent: rolling24hTotal,
});

if (!auth.ok) return reject(auth.code); // AUTH_* from spec §12
```

Both functions return `{ ok, code, reason }` and never throw on hostile input — malformed bytes are a rejection, not an exception. The only throws are programmer errors (for example, forgetting `owner`, which would otherwise mean verifying authenticity against nothing).

## What it does not do

- **No chain access.** `revoked`, `nonceHighWater` and `dailySpent` are inputs. Pass the on-chain counters where you have them.
- **No settlement.** It cannot move funds, and it cannot tell you that a payment landed. Use the receipt checks in spec §8.3.
- **No PQC.** The mandate is secp256k1, signed by the owner's EVM key. The post-quantum root in `aegis-vault` is a separate layer.
- **No policy whitelists.** Recipient/method/contract allow-lists stay on-chain (spec §4.1).

## Test vectors

`test/mandate.test.js` asserts the §14 vectors byte-for-byte, including the regenerated ones (the first draft of the spec used checksum-cased hex, which its own §5 rule rejects).

```bash
npm test --workspace packages/guardrail-mandate
```

28 tests: digest equality, both happy paths, tampering, high-`s`, replay, window/asset/chain/merchant mismatches, and non-canonical encodings.
