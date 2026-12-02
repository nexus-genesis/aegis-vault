# Security Review — Statement of Work (external)

**Subject:** Aegis Vault — delegated authorization for autonomous agents  
**Repository:** https://github.com/nexus-genesis/aegis-vault  
**Status of this document:** draft for quoting, not a signed agreement

This is the external-facing companion to the internal scope documents. It exists
so an auditor can price the work without first reading 4,000 lines of internal
notes.

---

## 1. What is being reviewed

Aegis Vault sits between agent identity (ERC-8004) and agent payments (x402 /
AP2). It answers one question: **what is this agent allowed to spend, and who
enforced it.**

Two properties are load-bearing:

1. **The limit is enforced by code the agent cannot reach.** A compromised agent
   with a valid key still cannot exceed its session ceiling.
2. **The authority is verifiable offline.** A merchant can check an owner-issued
   mandate without trusting our server.

The work is split into two lots. They are independent and can be quoted and
scheduled separately.

### Lot A — key custody and session lifecycle (existing scope)

| Module | Path | ~lines |
|---|---|---|
| Encrypted envelope (AES-256-GCM) | `packages/agent-keys/src/encryption.js` | 176 |
| Three-layer derivation | `packages/agent-keys/src/derivation.js` | 139 |
| Human takeover / limits | `packages/agent-keys/src/takeover.js` | 481 |
| Session keys | `packages/agent-keys/src/session.js` | 389 |
| Custody tokens | `packages/agent-keys/src/custody.js` | 97 |
| Isolated signing process | `src/signer.js` + `signer-worker.js` | 775 |
| Memory hygiene | `packages/agent-keys/src/secure.js` | 227 |
| Wallet lifecycle | `wallet.js` + `bindMasterKey.js` + `address.js` | 424 |

Approx. 2,700 lines. Detailed question list: `PHASE2-AUDIT-SCOPE-SPEC.md` §3 (domains A–E).

### Lot B — on-chain settlement and offline authority (new, Dec 2026)

| Module | Path | ~lines |
|---|---|---|
| Settlement leg | `contracts/solidity/src/SmartAccount.sol` (delta: `settlementToken`, `enableSettlement`, `_safeTransfer`, `_parseAddress`, `nonReentrant`) | 141 |
| Settlement tests | `contracts/solidity/test/Settlement.t.sol` + mocks | 284 |
| Spend Mandate verifier | `packages/guardrail-mandate/src/index.js` | 330 |
| Mandate specification | `docs/SPEND-MANDATE-SPEC.md` | 420 |
| AP2 authority binding | `packages/guardrail-ap2/src/index.js` (delta) | 25 |

Approx. 1,200 lines including the spec.

**This lot changes a premise of Lot A.** Lot A was reviewed under the assumption
that the contract never moved funds. It now does. Threat areas that did not
exist before: reentrancy through a hostile token, non-standard ERC-20 return
shapes, partial-execution ordering, and cross-language JSON canonicalization in
the verifier.

Detailed question list: `PHASE2B-AUDIT-ADDENDUM.md` §3 (domains G–I).

---

## 2. Out of scope

- `@noble/post-quantum` and the thin `pqc.js` wrapper (upstream audits apply).
- MCP/HTTP transport, mTLS, replay store (reviewed separately).
- `agent-sdk` coordination layer (forum, transport, verifier).
- Solana: there is no on-chain enforcement program; do not spend time looking
  for one. The spec says so explicitly (§8.3, §13.10).
- The archived L1 chain (`archive/L1/`).
- TEE, side channels, physical access.
- AP2 / SD-JWT JOSE envelope encoding — delegated to integrators.

---

## 3. Deliverables

1. Findings report with severity (Critical / High / Medium / Low / Informational),
   each with: affected code, preconditions, impact, and a concrete reproduction.
2. **Working proof of concept for every Critical and High** — a test, a script,
   or a transaction sequence. "Theoretically possible" is not accepted.
3. For the verifier: at least one empirical example of a canonicalization
   differential if one exists; otherwise a written argument for why none does.
4. Retest of fixes, with a per-finding status.
5. A signed scope statement listing exactly what was and was not reviewed.

---

## 4. Materials provided

- Repository at a pinned commit; all tests runnable offline.
- `SECURITY_INVARIANTS.md` — 12 invariants, each with an attack-path matrix and
  a test mapping. Acceptance criterion is **fail-closed on every listed path**.
- `docs/SPEND-MANDATE-SPEC.md` — normative byte-level format, including test
  vectors reproduced by `npm test --workspace packages/guardrail-mandate`.
- Deployment evidence on Base Sepolia: contract, 7 scenarios, 5 rejections with
  on-chain `status = 0` receipts.
- CI: Node 18/20/22 + Foundry, on every push.

## 5. Work we have already done (to keep the quote honest)

- 49 Foundry tests, including fuzz coverage of the settlement amount path
  (exact transfer inside the ceiling, zero movement above it).
- 697 npm tests across 9 packages; the mandate verifier has 28, including
  high-`s`, duplicate-key and checksum-casing rejections.
- Two real defects found and fixed during self-review, both documented in the
  pull request: a self-contradictory test vector in the spec, and a missing
  authority binding in the AP2 evidence layer.

We are not asking the auditor to confirm that the tests pass. We are asking what
the tests do not cover.

## 6. Commercials

- Quote **per lot** (A, B) and, optionally, combined.
- Fixed fee preferred; hourly is acceptable if the estimate is capped.
- Please state which findings would be **blocking** for a 1.0 release, in your
  own severity model — we would rather know the bar than negotiate it later.

## 7. Contact

`security@` address and legal entity to be supplied by the maintainer before
engagement. This document is a draft and creates no obligation.
