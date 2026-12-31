# Aegis Vault

> **Delegated authorization & key custody for AI agents.** Your agent has a
> wallet — Aegis Vault is the guardrail: post-quantum root identity, tiered
> spend limits, human takeover, session narrowing. **Private keys never leave
> the agent or browser.**

One-line position: the authorization layer **between** EIP-8004 (identity)
and x402 (payments) — how much an agent may spend, which operations need a
human sign-off, and how to take back control when the agent is compromised.

```
EIP-8004  →  who is the agent            (identity)
x402      →  how it pays                 (payments)
Aegis     →  what it is allowed to do    (delegated authorization)
```

## What it does

- **Self-custody**: agent keys are generated on the agent/browser and never leave the caller
- **Post-quantum root**: CRYSTALS-Dilithium2 / ML-DSA-44 (NIST FIPS 204) identity
- **Tiered limits**: small amounts auto-approved, medium time-locked (revocable), large require human approval. The **hard boundary is the on-chain `SmartAccount`**; the signing layer is defence in depth and only holds while the process that supplies the passphrase is trusted (see the honest note below)
- **Human takeover**: mid-operation control-change guard rolls back in-flight spends; 48h policy timelock on policy changes
- **Session narrowing**: derived sessions can only narrow privileges, never widen
- **Multi-chain**: one PQC root derives EVM (secp256k1) and Solana (ed25519) addresses
- **On-chain caveat**: the `SmartAccount` authenticates a registered EVM address via secp256k1 `ecrecover`; it does **not** verify that the address was derived from the PQC root (`registerSession` only rejects the zero address). PQC-derived address is an off-chain convention, not an on-chain credential

## Packages

| Package | Purpose |
|---|---|
| `aegis-vault` | Security core: PQC keys, AES-256-GCM envelopes, three-tier derivation, custody, takeover |
| `aegis-vault-cli` | CLI for the core |
| `aegis-vault-mcp` | Local MCP exposure of the core |
| `aegis-agent-sdk` | Agent framework: self-sovereign identity + coordination |
| `aegis-chain-eth` / `aegis-chain-sol` | EVM / Solana adapters derived from the PQC root |
| `aegis-chain-adapters` | One PQC root → addresses on every supported chain |
| `aegis-agent-mcp` | MCP server for Claude Desktop, Cursor, Continue |
| `aegis-guardrail-x402` | Spend guardrail inside the x402 payment flow |
| `aegis-guardrail-ap2` | AP2 evidence binding: the evidence must be the evidence that was authorized |
| `aegis-guardrail-mandate` | Spend-mandate codec + reference verifier (spec v1) |
| `aegis-erc8004` | ERC-8004 agent registry helpers |

## Quickstart

```bash
npm i aegis-vault
```

```js
import { PQCWallet, checkSpendAllowedTiered, createSessionKey } from 'aegis-vault';

const wallet = await PQCWallet.generate();
const envelope = wallet.exportEncrypted('a-strong-passphrase');

// Guardrail before any spend
const decision = checkSpendAllowedTiered(
  { type: 'limit', maxPerTx: '10', maxDaily: '100' },
  { amount: '50', spentToday: '20' }
);
// → { allowed: false, reason: 'exceeds maxPerTx 10' }   (50 > maxPerTx 10)
```

## Security posture (honest)

- Status vocabulary: `SPECIFIED → IMPLEMENTED → TESTED → SECURITY-REVIEWED → PRODUCTION-READY`. This repository is at most **TESTED (local Node 881/881 + Solidity 122/122 + Rust 23/23)** after the internal remediation; it is **not** `SECURITY-REVIEWED` or `PRODUCTION-READY`.
- Internal security remediation (P0-1 ~ P0-3, P1-1 ~ P1-5) findings, fixes, tests and residual risks:
  [SECURITY_FINAL_REPORT.md](SECURITY_FINAL_REPORT.md) · [SECURITY_FIXES.md](SECURITY_FIXES.md) ·
  [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) · [SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md) ·
  [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md).
- Underlying crypto (`@noble/post-quantum`) is audited by the Noble team — that audit does **not** cover this repository.
- The upper-layer composition (envelope KDF, takeover state machine, limit enforcement, session narrowing, multi-chain derivation) is **under audit** — see [docs/audit/PHASE2-AUDIT-SCOPE-SPEC.md](docs/audit/PHASE2-AUDIT-SCOPE-SPEC.md). Do not treat it as production-attested until the report is published.
- **The signer subprocess is not a trust boundary.** It enforces policy for callers that cannot open the envelope, but the parent process supplies the passphrase, so whoever controls the parent can decrypt the key or re-seal the envelope with wider limits. Treat the signer as defence in depth; the only limit an agent cannot bypass is the one enforced on-chain. KMS/HSM is **not implemented** (`SIGNER_SECURITY_MODEL.kmsBacked=false`).
- **Multi-instance spend ledger**: `createSqliteSpendLedger(file)` (Node >= 22.5, `node:sqlite`, WAL + `BEGIN IMMEDIATE`) serializes daily-budget reservations across processes on the same host/shared filesystem. For cross-host deployments, `createRedisSpendLedger(client)` executes the same async ledger contract as atomic server-side Lua against a Redis client (`eval(script, numKeys, ...args)`), with arbitrary-precision decimal string amounts and fail-closed errors. Honest boundary: the Redis adapter is verified with a local Lua VM + in-memory Redis command simulator (7 tests), **not against a real Redis server/cluster yet**; production needs real Redis persistence/failover/timeout/monitoring drills.
- **Audit log**: hash-chain + event IDs/sequence + fail-closed write policy + multi-instance file lock + checkpoint truncation detection are implemented and tested locally. Privileged `ChainConnection` broadcasts audit before broadcast (fail-closed), and `NODE_ENV=production`/`AUDIT_PRODUCTION_STRICT=1` refuses startup unless durable log + anchoring config are complete. On-chain anchoring (`AuditAnchor.sol`) is opt-in and off by default; production must configure `AUDIT_LOG_FILE`, `AUDIT_REQUIRE_DURABLE=1` and an external anchor/collector.
- **Solidity status**: P1-3 whitelist fail-closed changes, task-4 independent `RootIdentityRegistry.sol`, and task-19 root binding / revocation cascade in `contracts/solidity/src/SmartAccount.sol` are compiled with pinned solc 0.8.24 and tested with Foundry v1.11.0: **122/122 contract tests pass** (including 3 P1-3 whitelist tests, 11 root-identity registry tests and 14 root-bound SmartAccount/cascade tests). Solc/Foundry are not installed globally; CI must pin versions and rebuild `contracts/solidity/out/` (gitignored) before Node tests.
- **PQC root identity binding (plan B + task 19)**: `packages/chain-eth/src/root-identity.js` creates and verifies ML-DSA-signed `RootIdentityRecord`s off-chain; `RootIdentityRegistry.sol` is an independent on-chain registry (register/rotate/revoke, admin-writable `registryKey`) storing only the `recordHash` commitment. Task 19 adds `SmartAccount.bindRootRegistry` (owner-only, one-shot immutable): once bound, legacy `registerSession` reverts (`RootBindingRequired`), `registerRootBoundSession` requires an active root with `record.ethAddress == agentEvmAddress`, `executeFromAgent` re-checks root active/address on every call (revocation/rotation/expiry immediately `RootBindingInactive`, `sessionMaxLoss=0`), and permissionless idempotent `cascadeRootRevocation` (plus paged variant) materializes `sessions[].revoked=true`; `ChainConnection` and `DeploySmartAccount.s.sol` (`ROOT_REGISTRY_ADDR` required) are wired. Honest boundaries: **the chain still does not verify ML-DSA**, does not prove the ETH address is deterministically derived from the PQC public key (derivation uses the private-key hash), **existing deployments that never called `bindRootRegistry` remain legacy/unbound and need migration**, materializing `revoked` requires someone to call the permissionless cascade (execution is already rejected before that), and the JS in-memory engine / MCP `smart_account_setup` deployment path do not yet wire root binding. Protocol/ABI/storage change needs independent review and testnet validation. See [docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md](docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md) §5.3–§6.
- **Solana guard program (task 5 — source only, not deployed)**: `contracts/solana/aegis-guard` contains a `solana-program` 2.2.1 Rust program with session PDA + vault token PDA enforcing per-tx/daily caps, whitelist fail-closed, expiry/revocation/freeze, monotonic nonce and owner-only admin/withdraw. It passes 23 Rust unit tests (pure policy/encoding/PDA) but has **not** been built to SBF, run under `solana-program-test`/validator, audited or deployed, and uses a placeholder program id. `CHAIN_SECURITY_MODEL` for Solana therefore remains `off-chain-soft` (`programDeployed:false`).
- Known open gaps are tracked in [SECURITY_GAP_ANALYSIS.md](SECURITY_GAP_ANALYSIS.md) and [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md).
- **Hard on-chain limits are EVM-first.** The SmartAccount carries per-tx / daily / account-level caps as typed on-chain reverts (INV-005/007). On Solana, limits are enforced by the guardrail (off-chain, signed snapshots + audit chain) — there is **no on-chain enforcement program yet**; treat Solana as soft-guardrail until a minimal on-chain limit program ships.

## Documentation

- [Offline guardrail demo](docs/DEMO-GUIDE.md) — verified x402 → AP2 → ERC-8004 walkthrough

- [STATUS.md](STATUS.md) — current state
- [Spend Mandate spec](docs/SPEND-MANDATE-SPEC.md) — the authority layer: limits, offline verification, on-chain settlement
- [Security policy](SECURITY.md) / [Historical audit (archived, NexusGenesis L1)](SECURITY_AUDIT.md) / [Gap analysis](SECURITY_GAP_ANALYSIS.md) / [Invariants](SECURITY_INVARIANTS.md)
- Security remediation reports: [Final](SECURITY_FINAL_REPORT.md) / [Fixes](SECURITY_FIXES.md) / [Findings](SECURITY_FINDINGS.md) / [Tests](SECURITY_TEST_REPORT.md) / [Residual risks](SECURITY_RESIDUAL_RISKS.md) / [Baseline](SECURITY_BASELINE.md)
- [Phase 2 audit scope spec](docs/audit/PHASE2-AUDIT-SCOPE-SPEC.md)

## Origin

Aegis Vault continues the security-core work previously published as
`nexusgenesis-agent-keys` (repo: `nexus-genesis/nexusgenesis`). The former
project's independent L1 chain was archived in 2026-09 (zero third-party
users, no economic value); this repository carries forward only the agent
key-custody / authorization layer.

## License

MIT
