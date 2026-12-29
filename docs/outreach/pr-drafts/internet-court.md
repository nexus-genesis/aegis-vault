# Issue 草稿 — Internet Court

**状态**：已提交（2026-12-29）
**目标仓库**：`internet-court/internet-court-skill`（7,395 stars，2026-12-25 活跃，consortium-backed）
**依据**（2026-12-29 抓取）：
- 仓库定位是 agent-to-agent commerce 的 trust layer，按 6 层组织（layer 4 支付/托管、layer 6 验证/争议）。
- 已接受第三方 skill 的 PR（如 #47 NullClear x402 escrow/pre-sign firewall、#48 TruceHQ mediation），说明外部贡献路径存在。
- 当前 stack 能证明“钱动了 / 托管状态 / 由谁裁决”，但争议时缺少一份可移植的“谁授权了这个 agent 付这笔钱、上限多少、到什么时候”的证据。

## 标题

```
Proposal: authorization-evidence connector — pre-sign spend guardrail + signed snapshot (Aegis)
```

## 正文

```markdown
## What

I'd like to propose a connector skill for layer 4 / layer 6: **authorization evidence** for
agent payments.

Today the stack can show that funds moved (x402 receipt, escrow state) and that a chosen judge
can resolve a dispute. What is still missing at dispute time is a portable answer to: *which
principal authorized this agent to pay this payee, up to what ceiling, and until when?* A wallet
key or a local spend cap proves control, not delegated authority.

## What Aegis adds

aegis-vault (MIT, npm, 13 packages) emits a signed authorization snapshot **before** an x402
payment is signed:

- policy: per-tx / daily ceiling, allowed recipients / assets / chains, tiered
  allow / HOLD (revocable timelock) / human approval / deny;
- snapshot: canonical JSON with agentId, amount, payTo, nonce, TTL; signed by the caller's
  signer (session key, PQC key, remote signer/KMS); verifiable offline; fail-closed on
  tamper or replay;
- optional on-chain enforcement via SmartAccount (typed reverts `AmountExceedsPerTx`,
  `SelfEscalationRejected`); Base Sepolia evidence: 2 successful USDC transfers and 5 rejected
  at `0xAcD182Dd5E1fb64f22C4d4B9142A691D9fd26Fc3`;
- AP2 mandate co-signing and ERC-8004 KYA anchoring exist in separate packages.

In a dispute the evidence bundle becomes: payment receipt + signed authorization snapshot
(+ optional mandate), so the judge can check whether the agent stayed inside the authority it
was given.

## Evidence / runnable

- repo: https://github.com/nexus-genesis/aegis-vault
- 769 JS tests + 94 Foundry tests; `npm run e2e:x402 --workspace aegis-examples`
- official `@x402/fetch` integration:
  https://github.com/nexus-genesis/aegis-vault/blob/main/examples/x402-real-settlement.mjs
- free scanner for agent-payment risk patterns: `npx aegis-agent-payment-scan`

## Proposal

Would an `integrations/aegis-authorization-guardrail/` connector (SKILL.md + references) fit the
repository? Or, if you prefer vendored skills, we can publish a SKILL.md upstream in our repo
and follow your `skills-lock.json` / `NOTICE.md` process.

Happy to write it to your layout. If this is out of scope or better placed elsewhere, tell me
and I won't follow up.
```
```
