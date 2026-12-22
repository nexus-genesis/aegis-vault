# Security Review — Statement of Work (external)

**Subject:** Aegis Vault — delegated authorization for autonomous agents  
**Repository:** https://github.com/nexus-genesis/aegis-vault  
**Status of this document:** draft v2 (numbers refreshed 2026-12-22), for quoting, not a signed agreement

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
| Encrypted envelope (AES-256-GCM) | `packages/agent-keys/src/encryption.js` | 339 |
| Three-layer derivation | `packages/agent-keys/src/derivation.js` | 480 |
| Human takeover / limits | `packages/agent-keys/src/takeover.js` | 682 |
| Session keys | `packages/agent-keys/src/session.js` | 474 |
| Custody tokens | `packages/agent-keys/src/custody.js` | 209 |
| Isolated signing process | `packages/agent-keys/src/signer.js` + `signer-worker.js` | 867 |
| Memory hygiene | `packages/agent-keys/src/secure.js` | 227 |
| Wallet lifecycle | `wallet.js` + `bindMasterKey.js` + `address.js` | 480 |

Approx. 3,800 lines (measured 2026-12-22; includes envelope v2 AAD, session v2 canonical
signing + `authorizeSessionAccess`, custody `jti`/revocation, signer worker env whitelist
and legacy `sign()` disabled by default). Detailed question lists:
`PHASE2-AUDIT-SCOPE-SPEC.md` §3 (domains A–E) and `PHASE2C-AUDIT-ADDENDUM.md` §2–§3
(phase 2–5 changes and pre-audit hardening).

### Lot B — on-chain settlement and offline authority (new, Dec 2026)

| Module | Path | ~lines |
|---|---|---|
| Settlement leg | `contracts/solidity/src/SmartAccount.sol` (delta: `settlementToken`, `enableSettlement`, `_safeTransfer`, `_parseAddress`, `nonReentrant`) | 141 |
| Settlement tests | `contracts/solidity/test/Settlement.t.sol` + mocks | 284 |
| Spend Mandate verifier | `packages/guardrail-mandate/src/index.js` | 296 |
| Mandate specification | `docs/SPEND-MANDATE-SPEC.md` | 378 |
| AP2 authority binding | `packages/guardrail-ap2/src/index.js` (delta) | 25 |
| Signature scheme registry | `packages/chain-adapters/src/signature-schemes.js` | 118 |
| Intent verifier interface + ECDSA reference | `contracts/solidity/src/IIntentVerifier.sol` + `EcdsaIntentVerifier.sol` | 77 |

Approx. 1,300 lines including the spec and the new verifier interface (measured 2026-12-22).

**This lot changes a premise of Lot A.** Lot A was reviewed under the assumption
that the contract never moved funds. It now does. Threat areas that did not
exist before: reentrancy through a hostile token, non-standard ERC-20 return
shapes, partial-execution ordering, and cross-language JSON canonicalization in
the verifier.

Detailed question lists: `PHASE2B-AUDIT-ADDENDUM.md` §3 (domains G–I) and
`PHASE2C-AUDIT-ADDENDUM.md` §2, §4 (domains J–K).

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
  on-chain `status = 0` receipts; plus two live x402 settlement receipts
  (`0x91c4f21749ca6ecf24463a0313917f76f40cdb87416ab047470d439b5920be92`,
  `0x6885e9e6cd573fcf2c47710ea3af216eef0fbdc61d1f6dfed1ae3ca6822acc4d`).
- CI: Node 18/20/22 + Foundry, on every push.
- **Audit baseline (`AUDIT_BASELINE_SHA`):** `0b84e9b7132cb0a8e5f683c69a7934e1789e2313`
  (upstream `main` after PR #11 was merged on 2026-12-22). Auditors clone this
  exact commit; any later security-relevant change requires re-baselining per
  the freeze rule in `AUDIT-SCHEDULE.md` §7.

## 5. Work we have already done (to keep the quote honest)

- 94 Foundry tests (including `IntentVerifier.t.sol`, `Settlement.t.sol`,
  `V2Expectations.t.sol`, `V21Expectations.t.sol`, and `AuditAnchor.t.sol`),
  with fuzz coverage of the settlement amount path (exact transfer inside the
  ceiling, zero movement above it).
- 769 npm tests across 11 packages (measured 2026-12-22; aggregate run
  765 pass + 4 `mcp-server` smoke tests hitting the local dev-chain spawn
  timeout under sandbox load; re-run of those 4 with
  `SMOKE_CHAIN_TIMEOUT_MS=600000`: 4/4 pass); the mandate verifier has 28,
  including high-`s`, duplicate-key and checksum-casing rejections.
- Two real defects found and fixed during self-review, both documented in the
  pull request: a self-contradictory test vector in the spec, and a missing
  authority binding in the AP2 evidence layer.
- Phase 2 pre-audit hardening (Critical/High): session v2 canonical signing and
  `authorizeSessionAccess`, signer worker env whitelist + legacy `sign()`
  disabled by default, custody `jti`/revocation, `OpKeyVersionRegistry` v2
  rotation, monotonic clock, and v2 chain derivation — see
  `PHASE2C-AUDIT-ADDENDUM.md` §3 for the item-by-item list and test mapping.
- GAP-001 production secret hardening: `CHAIN_PROFILE=production` requires a
  KMS-backed secret resolver (`NEXUS_SECRET_BACKEND=kms` with Vault KV v2);
  plaintext env operation keys fail closed with
  `PRODUCTION_SECRET_BACKEND_REQUIRED` / `PRODUCTION_PLAINTEXT_KEY_REJECTED`.
  `local` and `testnet` profiles keep env-based key injection.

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
