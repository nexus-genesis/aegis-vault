# Issue 草稿 — qntx/openai

**状态**：已提交（2026-12-29）
**目标仓库**：`qntx/openai`（MIT，TypeScript，2026-12-23 活跃，262 stars）
**依据**（2026-12-29 抓取）：
- `X402OpenAI` 接受 `spendControls`（来自 `@x402/core`，默认 `$1`/笔上限、允许资产）与预构建 `x402Client`；`policies` 只做网络/方案偏好。
- `docs/index.mdx` 提醒重试可能产生多笔结算，但当前只有单笔上限，没有累计/日上限、人工审批或可验证回执。
- 仓库近期合并过外部 PR（如 #170），有 `examples/` 目录。

## 标题

```
examples: cumulative spend guard + signed authorization snapshot via x402Client hook
```

## 正文

```markdown
## Context

`spendControls` caps a single payment (default $1) and `policies` picks a network or scheme.
The docs also note that retries can settle another payment. That covers per-request risk, but
not the question an operator asks after a day of agent traffic: *what is the total this agent
may spend today, which payments needed approval, and can a third party verify that each spend
was authorized?*

`@x402/fetch` already exposes `onBeforePaymentCreation`, and `X402OpenAI` accepts a prebuilt
`x402Client`, so this can be shown without changing the client API.

## Proposed example

Add `examples/chat-guardrail.ts` (or a docs section) showing:

1. a per-agent daily cap and recipient allowlist enforced in `onBeforePaymentCreation`, before
   any EIP-3009 signature is created;
2. a signed authorization snapshot emitted on ALLOW (agentId, amount, payTo, nonce, TTL),
   verifiable offline;
3. a HOLD / approval-required path for mid-size payments (abort before signing, queue for human
   approval).

Sketch:

```ts
import { x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { createX402Guardrail, DECISIONS } from "aegis-guardrail-x402";
import { X402OpenAI } from "@qntx/openai";

const guardrail = createX402Guardrail({
  agentId: "agent-1",
  policy: { type: "limit", maxPerTx: "100000", maxDaily: "500000" },
  spentToday: () => ledger.spentToday("agent-1"),
  sign: (preimage) => sessionKey.signMessage(preimage),
});

const client = new x402Client()
  .register("eip155:8453", new ExactEvmScheme(account));

client.onBeforePaymentCreation(async ({ selectedRequirements }) => {
  const evaluation = await guardrail.evaluatePayment({
    amount: selectedRequirements.amount,
    payTo: selectedRequirements.payTo,
    asset: "USDC",
    chain: selectedRequirements.network,
    purpose: "openai chat completion",
  });
  if (evaluation.decision !== DECISIONS.ALLOW) {
    return { abort: true, reason: evaluation.reason };
  }
});

const openai = new X402OpenAI({ x402Client: client });
```

Exact option names can be trimmed to whatever fits the repo; the point is the hook is already
there and no core API change is required.

## Scope

I am not asking to change `X402OpenAI`'s API or add a dependency to core. An example/docs entry
would be enough to show the pattern; teams that want the full tiered policy can install
`aegis-guardrail-x402` (MIT, npm) themselves.

## Evidence

- `aegis-guardrail-x402@0.2.1` on npm; fail-closed evaluation + signed snapshots.
- Official `@x402/fetch` integration using the same hook:
  https://github.com/nexus-genesis/aegis-vault/blob/main/examples/x402-real-settlement.mjs
- Base Sepolia settlement evidence: 2 successful USDC transfers and 5 rejected (over per-tx,
  over daily, tampered, replay, paused) at `0xAcD182Dd5E1fb64f22C4d4B9142A691D9fd26Fc3`.

Happy to open the PR if this fits. If it is out of scope, say so and I will not follow up.
```
```
