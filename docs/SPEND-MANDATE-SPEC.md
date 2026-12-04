# Spend Mandate Specification

**Version:** 1.0-preview  
**Status:** Draft — implementable, not yet frozen  
**Scope:** How an owner grants an autonomous agent permission to spend, how a
merchant verifies that permission without trusting the Aegis backend, and how
each payment is authorized and settled on-chain.

---

## 1. Purpose

An agent that can move money needs a permission boundary that survives the agent
being compromised. That boundary has three parts:

1. **Spend Mandate** — the owner's signed statement: *this agent key may spend up
   to X per transaction, Y per day, of asset A, on chain C, until time T.*
2. **Payment authorization** — the agent's signed statement for one specific
   payment: *pay 0.01 USDC to this merchant, nonce N.*
3. **Settlement receipt** — the on-chain proof that the payment executed under
   those constraints.

A merchant must be able to verify 1 and 2 **offline**, and 3 **directly
on-chain**. Neither should require trusting an Aegis API server.

### Non-goals

- Does not implement AP2, and does not define its field names.
- Does not encode SD-JWT / JWS envelopes — that stays with the integrator.
- Does not cover the agent's post-quantum identity (Dilithium) or MCP key custody.
- Does not define pricing, invoicing, or fiat rails.
- Does not replace the on-chain `Session` struct. The contract remains the sole
  authority for settlement; the mandate is a portable, verifiable mirror of it.

---

## 2. Where this sits

Aegis is a stack, not a single object. Each layer answers a different question,
and conflating them is the most common integration mistake.

| Layer | Question it answers | Artifact | Lives in |
|---|---|---|---|
| Identity | *Who is this agent?* | ERC-8004 registration / KYA commitment | `registry-8004` |
| **Authority** | *What may this agent spend?* | **Spend Mandate** — this spec | `SmartAccount` session + this spec |
| Decision | *May this payment proceed right now?* | tiered verdict + signed snapshot | `guardrail-x402` |
| Evidence | *Can a third party dispute this later?* | AP2-shaped Payment Mandate + cosignature | `guardrail-ap2` |
| Settlement | *Did the money actually move?* | tx receipt + `Settled` (settlement) / `Validated` (validate-only) | `SmartAccount` |

```
owner  --signs-->  Spend Mandate            (authority; this spec)
                        │
agent  ------------>  merchant
                        │
                        ├─ guardrail-x402  --decision + snapshot-->  ap2  --> Payment Mandate
                        │                                        (evidence)
                        └─ executeFromAgent --> SmartAccount --transfer--> merchant
                                                 (settlement)
```

### 2.1 Spend Mandate vs. AP2 Payment Mandate

These are deliberately **not** the same object and must not be merged.

| | Spend Mandate (this spec) | AP2 Payment Mandate (`guardrail-ap2`) |
|---|---|---|
| Signed by | owner | guardrail signer (co-signature over payload + snapshot) |
| Lifetime | hours to days | one payment |
| Answers | "what is this agent allowed to spend" | "this payment was covered by a policy decision" |
| Contains limits | yes | no (references a snapshot hash) |
| Verifiable offline | yes | yes, given the snapshot |
| Replaces the other | no | no |

A Spend Mandate **bounds** what a per-payment decision may approve. It does not
grant any specific payment. An AP2 Payment Mandate **evidences** a decision; it
does not grant authority. A merchant that checks only one of them has checked
half the story.

---

## 3. Terminology

| Term | Meaning |
|---|---|
| **Account** | The `SmartAccount` contract that holds the funds (`account` in the mandate). |
| **Owner** | The EOA that controls the Account (`SmartAccount.owner()`). |
| **Agent key** | The secp256k1 key that signs payment authorizations (`agentEvmAddress` on-chain). It never holds funds. The on-chain contract stores whatever non-zero address the owner registered; M7 reconciliation compares that address to the mandate, but neither the chain nor this spec proves the address was derived from a PQC root. |
| **Session** | The on-chain record of a mandate (`SmartAccount.sessions(sessionId)`). |
| **Settlement token** | The ERC-20 the Account pays from (`SmartAccount.settlementToken(sessionId)`). Bound by the owner via `enableSettlement`. |
| **Merchant** | The party accepting payment and verifying the mandate. |

---

## 4. Mandate

### 4.1 Fields

Serialized as canonical JSON (see §5). Field order below is normative.

| # | Field | Type | Notes |
|---|---|---|---|
| 1 | `v` | integer | Must be `1`. |
| 2 | `account` | string | `0x` + 40 lowercase hex. The SmartAccount address. |
| 3 | `sessionId` | string | `0x` + 64 lowercase hex. |
| 4 | `agentId` | string | Non-empty, UTF-8. Matches on-chain `agentId`. |
| 5 | `agentKey` | string | `0x` + 40 lowercase hex. Matches on-chain `agentEvmAddress`. |
| 6 | `chainId` | integer | Chain where settlement occurs (e.g. `84532`). |
| 7 | `asset` | string | `0x` + 40 lowercase hex. The **settlement token address**, not a symbol. |
| 8 | `maxPerTx` | string | Base units, decimal string. No `0x`, no exponent, no leading zeros. |
| 9 | `maxDaily` | string | Same encoding as `maxPerTx`. |
| 10 | `issuedAt` | integer | Unix milliseconds. |
| 11 | `expiresAt` | integer | Unix milliseconds. Must be `> issuedAt`. |

Deliberately excluded: recipient whitelist, method whitelist, contract whitelist.
Those remain on-chain only, so a merchant that wants them must read the contract.
v2 may add a `policyHash` committing to them.

### 4.2 Example

```json
{"v":1,"account":"0x00000000000000000000000000000000000000ac","sessionId":"0xabababababababababababababababababababababababababababababababab","agentId":"agent-1","agentKey":"0x1563915e194d8cfba1943570603f7606a3115508","chainId":84532,"asset":"0x036cbd53842c5426634e7929541ec2318f3dcf7e","maxPerTx":"10000","maxDaily":"50000","issuedAt":1700000000000,"expiresAt":1700003600000}
```

---

## 5. Canonical serialization

Verification fails if the input is not already canonical. Rules:

1. UTF-8, no BOM, no trailing newline.
2. No whitespace anywhere.
3. Keys appear in the exact order of §4.1. No additional or missing keys.
4. String escaping: only what JSON requires (`"` `\` and control chars).
   Non-ASCII is emitted as raw UTF-8, not `\u` escapes.
5. Integer fields (`v`, `chainId`, `issuedAt`, `expiresAt`) are bare JSON numbers
   with no sign, no leading zeros, no exponent.
6. Hex strings are lowercase. `0X` prefix, checksum casing, or short-form
   addresses are rejected.
7. `maxPerTx` / `maxDaily` are JSON strings, never numbers (avoids IEEE-754
   rounding).

A verifier re-serializes the parsed object and rejects the mandate if the bytes
differ from the input.

---

## 6. Digest and signature

```
DOMAIN        = keccak256(utf8("NEXUSGENESIS_SPEND_MANDATE_V1"))
bodyHash      = keccak256(utf8(canonicalJson))
mandateDigest = keccak256( DOMAIN ‖ bodyHash )      // 64 bytes concatenated
```

- Curve: secp256k1.
- Signature encoding: 65 bytes, `r(32) ‖ s(32) ‖ v(1)`, `v ∈ {27, 28}`.
- Low-`s` (`s ≤ secp256k1n/2`) is required. High-`s` signatures are rejected.

The domain string is frozen for v1 even though the project was renamed; changing
it would invalidate every mandate in the wild. The **intent** digest (§7, §14.3)
has moved to EIP-712 typed data with a
`{name: "AegisVault", version: "2", chainId, verifyingContract}` domain; the
mandate JSON signature in this section is unchanged and remains v1 until the
mandate package itself is versioned.

This mirrors the existing intent pipeline (`hashIntentDigest` → `signIntentDigest`)
so integrators reuse one signer.

---

## 7. Payment authorization

The payment itself uses the existing `IntentFields`, unchanged.

```solidity
struct IntentFields {
    bytes32 sessionId;
    string  action;      // "transfer"
    string  chain;       // "ethereum"
    string  asset;       // symbol label, e.g. "USDC"
    uint256 amount;
    string  recipient;   // "0x…" merchant address
    string  contractAddr;// settlement token address, must equal mandate.asset
    string  method;      // "transfer"
    uint256 nonce;       // strictly increasing per session
    string  agentId;
    uint256 sessionIssuedAt;
    uint256 sessionExpiresAt;
}
```

> **Field naming (normative).** The Solidity struct names this slot `contractAddr`
> because `contract` is a reserved word. In the canonical JSON payload — and in
> every JS implementation — the same value travels as **`contract`**. It is the
> same slot in the same position; only the label differs. Integrators must use
> `contract` when building the payload, and reserve `contractAddr` for ABI/struct
> literals.

Digest (EIP-712 typed data — identical in JS and Solidity):

```
domain     = { name: "AegisVault", version: "2",
               chainId, verifyingContract: <Smart Account address> }
structHash = keccak256(abi.encode(
               INTENT_TYPEHASH,
               keccak256(action), keccak256(chain), keccak256(asset), amount,
               keccak256(recipient), keccak256(contractAddr), keccak256(method),
               nonce, keccak256(agentId), sessionIssuedAt, sessionExpiresAt,
               sessionId))
digest     = keccak256("\x19\x01" || domainSeparator || structHash)
```

with
`INTENT_TYPEHASH = keccak256("Intent(string action,string chain,string asset,uint256 amount,string recipient,string contractAddr,string method,uint256 nonce,string agentId,uint256 sessionIssuedAt,uint256 sessionExpiresAt,bytes32 sessionId)")`
and
`domainSeparator = keccak256(abi.encode(keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), keccak256("AegisVault"), keccak256("2"), chainId, verifyingContract))`.

The domain binds every signature to one chain and one Smart Account, so an
intent signed for account A on chain X is not replayable against account B or
on chain Y (H-2). There is no un-domain-separated (v1) fallback.

Signed by the **agent key**. 65-byte encoding as in §6.

> The mandate names the token by address (`asset`), while the intent names it by
> symbol (`asset`) plus address (`contract`). For settlement sessions the rule
> is `intent.contract == mandate.asset`. Since v2 the contract enforces this
> binding for settlement sessions: the signed `contractAddr` must parse to the
> session's bound settlement token (`TokenMismatch`), so an owner-key compromise
> can no longer silently redirect funds by changing the token. Binding is
> one-shot (`SettlementAlreadyBound`) and requires exactly one allowed asset
> (`AssetSetNotSingular`), so the signed `asset` label is pinned to the session's
> single symbol; the token's own `symbol()` is still not queried on-chain.

**On-chain events (v2.1).**

| Event | Emitted when | Meaning |
|---|---|---|
| `SessionPolicy(sessionId, maxPerTx, maxDaily)` | `registerSession` | policy snapshot for audit |
| `SessionWhitelist(sessionId, chains, assets, contracts, methods, recipients)` | `registerSession` | original strings; `contracts`/`recipients` are parsed addresses |
| `Executed(sessionId, txId, amount)` | every successful execute | **policy passed only**, not proof of transfer |
| `Validated(sessionId, txId, amount)` | validate-only session | no value moved |
| `Settled(sessionId, txId, recipient, token, amount, received, measured)` | bound settlement session | a transfer was attempted; `received` is authoritative only when `measured == true` |
| `SettlementEnabled(sessionId, token)` | `enableSettlement` | one-shot token binding |

---

## 8. Verification algorithm

Merchant-side, normative order. Any failure MUST reject.

### 8.1 Mandate

- **M1.** Base64url-decode; parse JSON; reject duplicate keys, unknown keys,
  wrong types.
- **M2.** Re-serialize canonically (§5) and compare byte-for-byte with the
  decoded input.
- **M3.** Recompute `mandateDigest`; `ecrecover` → `signer`. Require
  `signer == owner`, where `owner` is obtained from `SmartAccount(account).owner()`
  (recommended) or a pre-shared trust root.
- **M4.** `v == 1`; `chainId` equals the merchant's settlement chain.
- **M5.** `issuedAt ≤ now + 60_000` and `expiresAt > now`.
- **M6.** `asset` is on the merchant's accepted-token list.
- **M7.** If the merchant chooses on-chain reconciliation: `sessions(sessionId)`
  exists, `revoked == false`, `agentEvmAddress == agentKey`, session expiry
  matches, `settlementToken(sessionId) == asset`.

### 8.2 Authorization

- **A1.** Recompute the intent digest; `ecrecover` → `agentKey` from M3/M7.
- **A2.** `intent.sessionId == mandate.sessionId`.
- **A3.** `intent.contract == mandate.asset` (see the field-naming note in §7).
- **A4.** `intent.amount > 0` and `intent.amount ≤ maxPerTx`.
- **A5.** `intent.recipient` is the merchant's receiving address.
- **A6.** `intent.sessionIssuedAt == mandate.issuedAt` and
  `intent.sessionExpiresAt == mandate.expiresAt`.
- **A7.** `intent.nonce` is strictly greater than the highest nonce already
  accepted for this `sessionId` (see §10).
- **A8.** Rolling 24 h sum of accepted amounts for this `sessionId` plus
  `intent.amount ≤ maxDaily`. Merchants SHOULD prefer the on-chain counter when
  available. The on-chain counter counts whole 1 h buckets that overlap the last
  24 h, so it is conservative by up to one bucket width (1 h): "any 24 h ≤
  `maxDaily`" holds on-chain as a hard bound, and a merchant's own rolling sum
  can only be equal or lower. A compliant steady spender therefore has ~96%
  (24/25) of the nominal quota available on-chain.

### 8.3 Settlement

- **S1.** Relayer submits `executeFromAgent(intent, signature)`.
- **S2.** Require receipt `status == 1`. For a settlement session require
  `Settled(sessionId, txId, recipient, token, amount, received, measured)` with
  `amount == intent.amount`; use `received` only when `measured == true` and the
  token implements a consistent `balanceOf` (fee-on-transfer tokens report the
  net amount). When `measured == false`, `received` is the signed amount and
  MUST be treated as unverified. For a validate-only session require
  `Validated(sessionId, txId, amount)`. `Executed` alone proves policy approval,
  not that money moved.
- **S3.** Receipt = `{txHash, blockNumber, sessionId, txId, amount, token?, received?, measured?}`.

The contract re-runs every check in §8.2 that can be evaluated on-chain against
the signed bytes. A merchant that skips local checks still cannot be
over-charged; it can only be made to wait.

---

## 9. Freshness and revocation

| Mechanism | Strength | Notes |
|---|---|---|
| `expiresAt` | Hard, offline-checkable | Recommended TTL: 15 min for high-value, 24 h for consumer flows. |
| On-chain `revokeSession` | Authoritative, needs RPC | Always wins. Merchants doing S1 see it automatically. |
| Session expiry (`sessionExpiresAt`, ms) | Authoritative, needs RPC | Checked by the contract on every execution. |
| Revocation epoch (v2) | Offline-checkable | Not in v1. |

A merchant that never contacts the chain accepts the residual risk of a
revoked-but-unexpired mandate. That risk is bounded by `expiresAt` and by
`maxPerTx`.

---

## 10. Replay protection

- Intent `nonce` is **strictly increasing** per `sessionId`; the contract enforces
  `nonce > sessionLastNonce` and stores the new value.
- A verifier must keep `highestAcceptedNonce[sessionId]` and reject any
  `nonce ≤` that value. A set (rather than a high-water mark) is permitted only
  if the merchant explicitly supports out-of-order delivery; the default MUST be
  monotonic.
- Replays across chains are prevented by the mandate's `chainId` and by the
  on-chain session living on one chain.

---

## 11. Transport binding

For HTTP / x402-style flows:

```
X-Spend-Mandate:          v1.<base64url(canonicalJson)>.<65-byte-signature-hex>
X-Payment-Authorization:  v1.<base64url(canonicalIntentJson)>.<65-byte-signature-hex>
```

- Split on `.` — exactly three segments.
- Base64url without padding.
- Preserve the decoded JSON bytes; do not re-serialize before hashing.

Settlement receipts are returned in the response body:

```json
{"receipt":{"txHash":"0x…","blockNumber":12345678,"sessionId":"0x…","txId":"0x…","amount":"10000"}}
```

---

## 12. Error codes

| Code | Cause |
|---|---|
| `MANDATE_MALFORMED` | Not canonical, wrong types, unknown keys, bad base64. |
| `MANDATE_BAD_SIGNATURE` | Recovered signer is not the owner, or high-`s`. |
| `MANDATE_EXPIRED` | `expiresAt ≤ now`, or `issuedAt` in the future beyond skew. |
| `MANDATE_WRONG_CHAIN` | `chainId` mismatch. |
| `MANDATE_UNSUPPORTED_ASSET` | Token not accepted. |
| `MANDATE_REVOKED` | On-chain session revoked (only when reconciling). |
| `AUTH_BAD_SIGNATURE` | Recovered agent key ≠ mandate key. |
| `AUTH_SCOPE_MISMATCH` | sessionId / asset / window mismatch. |
| `AUTH_OVER_LIMIT` | Above `maxPerTx` or `maxDaily`. |
| `AUTH_REPLAY` | Nonce not greater than high-water mark. |
| `SETTLE_FAILED` | Receipt `status == 0`. |
| `SETTLE_TXID_MISMATCH` | `Settled` event does not match the authorization. |

---

## 13. Security considerations

1. **Owner key compromise is unbounded.** The mandate limits the agent, not the
   owner. Revocation and expiry do not help.
2. **Agent key compromise is bounded** by `maxPerTx`, `maxDaily`, whitelists,
   expiry, and the account ceiling — provided the merchant verifies A4/A8 and
   does not hold the agent's balance.
3. **Funds live in the Account, never the agent key.** Settlement is `transfer`
   from the Account. A model where the agent's EOA holds funds and grants
   `transferFrom` allowance is explicitly out of scope: it lets a compromised
   agent bypass the guard entirely.
4. **Symbols are not identities.** Always compare token addresses.
5. **Fee-on-transfer tokens break exact-amount settlement.** Reject tokens whose
   received amount differs from `amount`, or verify the recipient balance delta.
6. **Do not trust the merchant's RPC for authorization.** M3's owner lookup
   should use a trusted endpoint.
7. **Clock skew** is the only non-deterministic input; keep it ≤ 60 s.
8. **Mandate ≠ balance.** A valid mandate says nothing about whether the Account
   is funded.
9. **Reentrancy** is handled in-contract by a lock around `executeFromAgent`;
   merchants must not settle from inside a token callback.
10. **EVM only.** On Solana there is no on-chain enforcement program yet; limits
    are enforced by the guardrail (off-chain signed snapshots + audit chain).
    Treat §8.3 as EVM-specific until that ships.

---

## 14. Test vectors

All values below are reproducible and verified by `ecrecover`.

### 14.1 Keys

```
owner key  = 0x1111111111111111111111111111111111111111111111111111111111111111
owner addr = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A
agent key  = 0x2222222222222222222222222222222222222222222222222222222222222222
agent addr = 0x1563915e194D8CfBA1943570603F7606A3115508
```

### 14.2 Mandate

canonical JSON:

```json
{"v":1,"account":"0x00000000000000000000000000000000000000ac","sessionId":"0xabababababababababababababababababababababababababababababababab","agentId":"agent-1","agentKey":"0x1563915e194d8cfba1943570603f7606a3115508","chainId":84532,"asset":"0x036cbd53842c5426634e7929541ec2318f3dcf7e","maxPerTx":"10000","maxDaily":"50000","issuedAt":1700000000000,"expiresAt":1700003600000}
```

```
DOMAIN        = 0x36cf224f3f5967bec058a130e29e6b205393afce6d1931a8b8587ce115b4c004
bodyHash      = 0x864ece58f1d446aab5f1fcc8d195d4a4e457b411741e603fd48a044cf6be63d4
mandateDigest = 0x99c751482db0eff7659c1a71996b89ead23d77960957544c374947e7ccc0096e
signature     = 0x03a774f8f123ad8ce3460a40b02b514be5c7d5369d733835f873c76764299f840234170ac5dac4a25d660f65af4e67f05be8a0e74c218772718120644eeb5cd51c
recovered     = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A   // == owner
```

### 14.3 Payment authorization

```json
{"sessionId":"0xabababababababababababababababababababababababababababababababab","action":"transfer","chain":"ethereum","asset":"USDC","amount":10000,"recipient":"0x000000000000000000000000000000000000dEaD","contract":"0x036cbd53842c5426634e7929541ec2318f3dcf7e","method":"transfer","nonce":1,"agentId":"agent-1","sessionIssuedAt":1700000000000,"sessionExpiresAt":1700003600000}
```

```
EIP-712 domain = {name:"AegisVault", version:"2", chainId:84532,
                  verifyingContract:0x00000000000000000000000000000000000000ac}
structHash    = 0x5ed6876ddeb04ebd4b4e3bf69e2d0d2e39a429cd4c275f7e5434daa466449fb6
separator     = 0xc91ab8d92e3d2c2d9560cc66a55f506bd96146e755cb6a8e1f594af5a739ef23
intentDigest  = 0x58d15e5ecf12053c8eaf6f1474ad6b45f68d407cf33822af233adf4cc55e5f35
signature     = 0xa8d94755e0543ee4dad2e48d0d305d58f1bc9638309cf5d9e925e3b2199c6b847d0e65f6d8fdc3a3860e57d094cdfb0da720c59199c7ea0744a1432cdd5d17cf1c
recovered     = 0x1563915e194D8CfBA1943570603F7606A3115508   // == agent key
```

These four values are asserted by `packages/guardrail-mandate/test/mandate.test.js`.
Run `npm test --workspace packages/guardrail-mandate` to check them rather than
trusting this document.

---

## 15. Mapping to the current implementation

| Spec concept | Code |
|---|---|
| Intent digest | `packages/chain-eth/src/canonical.js` → `hashIntentDigest` (JS) / `SmartAccount.hashIntent` (Sol) |
| Intent signing | `signIntentDigest` |
| Session / limits | `SmartAccount.registerSession`, `sessions(sessionId)` |
| Settlement token | `SmartAccount.enableSettlement`, `settlementToken(sessionId)` |
| On-chain enforcement | `SmartAccount.executeFromAgent` (checks → `_safeTransfer`) |
| Off-chain decision | `packages/guardrail-x402` → `createX402Guardrail` |
| Mandate verification | `packages/guardrail-mandate` → `verifyMandate` / `verifyAuthorization` |
| Evidence binding | `packages/guardrail-ap2` → `createAp2MandateBuilder` |
| Session narrowing | `packages/agent-keys/src/session.js` |
| Reference run | `examples/demo-onchain-guard.mjs` |

---

## 16. Open questions (v2 candidates)

1. Move to EIP-712 with `{chainId, verifyingContract}` to remove the ad-hoc
   domain string.
2. Unify asset identification: address-only, drop the symbol field.
3. Commit the whitelists on-chain into a `policyHash` inside the mandate.
4. Revocation epoch / short-lived sub-mandates for offline merchants that never
   call RPC.
5. Multi-asset mandate (one session, several tokens).
6. Formal binding to AP2 `payment_mandate` field names and to x402 `402`
   negotiation.
7. A minimal Solana limit-enforcement program, so §8.3 is not EVM-only.
