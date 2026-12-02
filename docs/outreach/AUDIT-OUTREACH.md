# 审计询价 — 外发材料

配套文件：[`docs/audit/AUDIT-SOW-EXTERNAL.md`](../audit/AUDIT-SOW-EXTERNAL.md)（作为附件或链接）。

原则：**先说清"我们还没被审计、还没有用户"，再问价。** 藏这两点，第一轮回复就会被看穿，浪费的是双方时间。

---

## 1. 发给谁

按匹配度排序，不必广撒网——一次发 3–5 家，得到 2 家回复就够做比较。

| 类型 | 适合原因 | 说明 |
|---|---|---|
| 专注智能合约的小型事务所 | 合约只有 ~500 行，大所的固定成本摊不下来 | 优先。能接受"小范围、固定价"的团队 |
| 有 Rust/TS 背景的团队 | Lot A 是 TypeScript 密钥托管，不是 Solidity | 找同时能做链下代码的，否则 Lot A 要拆给第二家 |
| 公链生态资助的审计方 | Base / Optimism 生态常有补贴或折扣 | 需要先有 grant 关系 |

**不要**发给只做渗透测试、不做代码审计的；也不要发给要求"必须已有 TVL"的机构。

## 2. 邮件正文（英文，可直接用）

> **Subject:** Security review quote — Aegis Vault (agent spend authorization), 2 scoped lots
>
> Hi [name],
>
> We are building Aegis Vault, an authorization layer for autonomous agents: an owner issues a signed spend mandate, a smart account enforces the limit on-chain, and a merchant can verify both offline before releasing goods. Roughly 500 lines of Solidity plus a 330-line TypeScript verifier.
>
> **Where we are, honestly:** pre-1.0. No production users, no TVL, no prior audit. We are not asking you to certify a shipped product — we are trying to find out what it would cost to know whether the guarantees hold.
>
> The scope is split into two lots so they can be quoted independently:
>
> - **Lot A** — key custody and session lifecycle (~2,700 lines TypeScript)
> - **Lot B** — on-chain settlement and the offline authority verifier (~1,200 lines including the spec)
>
> Attached is a two-page SoW with paths, question lists, deliverables and out-of-scope items: [link]
>
> **What we have already done,** so the quote reflects residual risk rather than the whole surface: 49 Foundry tests (including fuzzing the settlement amount path), 697 npm tests, a Slither pass with every Medium finding dispositioned, and 12 written invariants each mapped to a test. Two real defects were found and fixed during self-review.
>
> Two specific questions:
>
> 1. Would you quote per lot, fixed fee?
> 2. In your severity model, which findings would be **blocking** for a 1.0 release?
>
> Happy to send the repo and the deployment evidence (Base Sepolia, 7 scenarios, 5 on-chain rejections) before any commitment.
>
> [Name] — [role], [entity]

## 3. 三行版（用于私信 / 论坛回帖）

> Building an agent spend-authorization layer (Solidity + TS verifier). Pre-1.0, no audit yet, no users.
> Two independently quotable lots, ~3,900 lines total. SoW: [link]
> Looking for a fixed-fee quote — mainly want to know what your blockers for 1.0 would be.

## 4. 跟进节奏

| 时点 | 动作 |
|---|---|
| D0 | 发 3–5 家，正文一致，只改称呼 |
| D+5 | 无回复则回一次原邮件（同一线程），只加一句"happy to answer scope questions" |
| D+10 | 仍无回复则放弃，不追第三次 |
| 收到报价 | 只问两件事：范围是否含 Lot B、是否含复审（retest） |

**不要**同时问价再砍价。小所对"先问价后压价"很敏感，宁可一开始就把范围切小。

## 5. 常见回复与应对

**"Can you share the repo first?"**
给只读链接或打包；`docs/` 全部可给。密钥材料永远不给（仓库里本来也没有）。

**"We only do full-scope audits."**
把 Lot A 拆给另一家，或把 Lot A 推到 1.1。**Lot B 优先**——它是新的、动钱的、没被审过的。

**"We need a budget range."**
给区间而不是一个数：说明"Lot B 是我们最关心的，预算优先给它"。不要虚构一个自己付不起的数字。

**"Do you have a timeline?"**
只说"没有硬性截止，质量优先"。给时间压力只会让对方加价或缩范围。

## 6. 纪律

- 不写"production-ready"、不写"battle-tested"、不写"used by N teams"。
- 不把 `Executed` 事件当成"资金已转移"的证据（2026-09 的材料犯过这个错，已更正）。
- 报价前不承诺任何交付日期。
- 拿到报告后先读 Critical/High 的 PoC，再谈价格。
