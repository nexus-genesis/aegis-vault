# 外呼日志

> 只记录事实：日期、目标、渠道、链接、状态。不记录对方回复内容的主观解读。
> 频率红线见 [PR-PLAYBOOK.md](PR-PLAYBOOK.md)：单仓库 ≤2 条/周，全局 ≤5 条/周。

| 日期 | 目标 | 渠道 | 链接 | 状态 | 备注 |
|---|---|---|---|---|---|
| 2026-12-13 | Octodamus (`Octodamus/octodamus-core`) | issue | [#9](https://github.com/Octodamus/octodamus-core/issues/9) | 待回复 | 提议在 x402 支付步骤前加授权快照；已附 `examples/octodamus-guardrail`；给出三种低摩擦退出选项（落库 / 移植 Python / 仅外部引用） |
| 2026-12-13 | JarvisClaw (`api-jarvisclaw/agent-intent-protocol`) | issue | [#2](https://github.com/api-jarvisclaw/agent-intent-protocol/issues/2) | 待回复 | 先承认其 `spend.ts` 两道门控与 `aip_execute_with_budget`，再把诉求收窄为「把门控绑定到可验证 mandate」；附 INV-005/INV-007 链上 typed revert 的 CI 证据 |
| 2026-12-29 | Internet Court (`internet-court/internet-court-skill`) | issue | [#51](https://github.com/internet-court/internet-court-skill/issues/51) | 待回复 | 提议 layer 4/6 的授权证据连接器：签名授权快照作为争议证据包的一半；给「integrations/ 连接器」与「vendored + skills-lock 流程」两种落点 |
| 2026-12-29 | qntx/openai (`qntx/openai`) | issue | [#174](https://github.com/qntx/openai/issues/174) | 待回复 | 用其已有的预构建 `x402Client` + `onBeforePaymentCreation` 展示日限额 / HOLD / 签名快照；明示不改核心 API、不加运行时依赖 |

## 待办外呼（按可触达性排序）

| 目标 | 渠道 | 草稿 | 状态 |
|---|---|---|---|
| Internet Court (`internet-court/internet-court-skill`) | GitHub issue | [internet-court.md](pr-drafts/internet-court.md) | ✅ 已发 [#51](https://github.com/internet-court/internet-court-skill/issues/51)（2026-12-29） |
| qntx/openai (`qntx/openai`) | GitHub issue | [qntx-openai.md](pr-drafts/qntx-openai.md) | ✅ 已发 [#174](https://github.com/qntx/openai/issues/174)（2026-12-29） |
| ActionBoundary (`hugoii/llm-agent-audit`) | 邮件 `jiahao@actionboundary.dev` | [actionboundary-email.md](messages/actionboundary-email.md) | 待人工发送 |
| AI Rook (`Ai-Rook/agentic-escrow`) | GitHub issue | [airook.md](pr-drafts/airook.md) | 草稿就绪；**2026-12-28 暂停发送**（旧名单整体暂停，见下） |
| Stratalize | 邮件 `security@stratalize.com` | [stratalize-email.md](messages/stratalize-email.md) | **暂停发送** |
| LogicNodes | 邮件 `denneyconner5@gmail.com` | [logicnodes-email.md](messages/logicnodes-email.md) | **暂停发送** |
| Langston | X DM `@walterj57301130` | [langston-x-dm.md](messages/langston-x-dm.md) | **暂停发送** |

## 2026-12-28 复盘与转向

- 已发 2 条 issue（2026-12-13）15 天 0 回复、0 评论；按 [PR-PLAYBOOK.md](PR-PLAYBOOK.md)「连续两周回复率为 0 停止外呼、换目标」执行。
- 复核目标活跃度（GitHub API，2026-12-28）：
  - `Octodamus/octodamus-core` 最后 push 2026-10-10（3 stars）
  - `api-jarvisclaw/agent-intent-protocol` 最后 push 2026-08-19（1 star）
  - 均为停更小仓库，继续等待或追发意义不大。
- 定位修正：旧名单多为 x402 **卖方**（API 端点提供方），其痛点是收款而非限额；真正的付费痛点在**买方**（控制 agent 花钱的团队/平台/钱包）。
- 下一批候选（活跃买方平台，待读代码后逐一触达，不群发）：
  - `vAPI-Network/vapi-network`（非托管 USDC 钱包 + x402 Call + spend caps + receipt ledger；2026-12-28 活跃）
  - `BlockRunAI/ClawRouter`（agent LLM router + x402 钱包；2026-12-21 活跃）
  - `qntx/openai`（OpenAI 兼容客户端 + 透明 x402 支付；2026-12-23 活跃）
  - `x402-foundation/x402`（官方协议仓库；2026-12-27 活跃，适合示例/讨论而非销售）
  - `Merit-Systems/x402scan`、`solana-foundation/pay`（生态目录/软护栏方向）
- 注意：官方 `@x402/core` 客户端已内置基础 `spendControls`（单笔 `maxAmountPerPayment`、允许资产），对外表述不能只讲「单笔限额」，应聚焦日累计、人工审批/HOLD、可验证授权快照、链上强制。

## 2026-12-29 代码复核与首批草稿

- **vAPI / ClawRouter 已排除首批**：两者代码都已有成熟 spend controls（vAPI：per-call/task/day caps、spend ledger、receipts、authorization state、ceiling；ClawRouter：per-request/hourly/daily/session caps、payee/network/asset allowlists、并发预留）。再推「加限额」是重复功能；除非能证明「可移植签名证据 / 链上强制」是它们具体缺口，否则不联系。
- **新首批目标（已读代码/文档后起草）**：
  - `internet-court/internet-court-skill`（7,395 stars，12-25 活跃）：layer 4/6 缺「谁授权 agent 付这笔钱、上限多少」的可移植证据；仓库接受第三方 skill PR（#47/#48）。草稿：[internet-court.md](pr-drafts/internet-court.md)
  - `qntx/openai`（262 stars，12-23 活跃）：只有官方单笔 `spendControls`，无日累计/审批/签名回执；已暴露预构建 `x402Client`，可零 API 改动加示例。草稿：[qntx-openai.md](pr-drafts/qntx-openai.md)
  - ActionBoundary（`hugoii/llm-agent-audit`，63 stars，12-26 活跃）：做 agent 授权/审批证据审查，与我们的签名快照互补。邮件草稿：[actionboundary-email.md](messages/actionboundary-email.md)
- **候选池（待看）**：`escro-ai/escro.ai`（Solana escrow，46 stars，12-26）、`Pactwright/Pactwright-Kit`（Stellar escrow/refunds，26 stars，12-28）、`affinidi-ai/agent-gateway`（agent proxy/policy，21 stars，12-29）、`solana-foundation/pay`（1,816 stars，12-24）、`x402-foundation/x402`（6,892 stars，12-29，官方仓库）。

## 指标

- 外呼总数：4
- 回复数：0
- 进入技术讨论：0
- 合并/接受：0
