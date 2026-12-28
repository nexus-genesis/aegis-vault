# 审计排期与执行计划（内部）

- **状态**：草案，内部使用
- **最后更新**：2026-12-22
- **关联文档**：
  [PHASE2-AUDIT-SCOPE-SPEC.md](./PHASE2-AUDIT-SCOPE-SPEC.md)、
  [PHASE2B-AUDIT-ADDENDUM.md](./PHASE2B-AUDIT-ADDENDUM.md)、
  [AUDIT-SOW-EXTERNAL.md](./AUDIT-SOW-EXTERNAL.md)、
  [SELF-REVIEW-STATIC.md](./SELF-REVIEW-STATIC.md)、
  [SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)

## 0. 结论摘要

- 审计分 **Lot A（密钥托管与会话生命周期）** 与 **Lot B（链上结算与离线授权）** 两批，沿用现有 SOW。
- 当前 **M0 内部就绪基本完成**：范围增量（`PHASE2C-AUDIT-ADDENDUM.md`）、SOW v2 数字、预算草案已补齐，
  审计基线 `AUDIT_BASELINE_SHA` 已固定为 `0b84e9b7132cb0a8e5f683c69a7934e1789e2313`（PR #11 合并后的 upstream `main`）；
  剩余：法务实体/联系地址、选商。
- 关键路径：**补范围增量 → 冻结基线 → 选商 → 执行 → 分级修复 → 复测 → 披露**。
- 冻结前不得再改安全相关代码；必须改时按 §7 重新基线。

## 1. 审计批次与基线

| 批次 | 覆盖内容 | 主要文档 |
|---|---|---|
| Lot A | 信封加密、三层派生、接管、会话、托管、签名进程、内存卫生、钱包生命周期 | `PHASE2-AUDIT-SCOPE-SPEC.md`（域 A–F） |
| Lot B | 结算腿、Spend Mandate 校验器、AP2 授权绑定 | `PHASE2B-AUDIT-ADDENDUM.md`（域 G–I） |

**基线规则**

- 冻结时在 SOW 中写入一个 **commit SHA**（`AUDIT_BASELINE_SHA`），不使用 tag。
  v0.8.0 的 tag 曾从 `6e1459d` 移到 `8e0abff`，tag 不再适合作为审计基线。
- **当前基线**：`AUDIT_BASELINE_SHA = 0b84e9b7132cb0a8e5f683c69a7934e1789e2313`
  （2026-12-22 PR #11 合并后的 upstream `main` HEAD）。
- 基线确定后，审计方 clone 该 SHA，CI 与测试命令固定不变。

## 2. 当前就绪度

| 项目 | 状态 | 说明 |
|---|---|---|
| 自审（Slither） | 已完成 | 无 Critical/High；Medium 均为设计选择或已 fail-closed |
| Foundry 测试 | 已完成 | **94 passed**（SOW v2 已刷新） |
| JS 测试 | 已完成 | 11 个包、**769 个用例**（SOW v2 已刷新；聚合 765 + smoke 超时复跑 4/4） |
| npm 发布 | 已完成 | 13 个包已发布（v0.8.1 轮次 + `aegis-agent-payment-scan@0.1.0`） |
| 外部 SOW | 草稿 v2 | 数字与范围已刷新（见 `AUDIT-SOW-EXTERNAL.md`），待补法务实体与联系地址 |
| 范围增量（Phase 2–5） | 已完成初版 | `PHASE2C-AUDIT-ADDENDUM.md` 已覆盖 §3 的 1–8 项与 Phase 2 审计前加固 |
| 预算文档 | 草案已建 | `docs/governance/PROPOSAL_AUDIT_BUDGET.md`（规划区间，待 M1 正式报价替换） |
| 法务实体与联系地址 | **缺失** | SOW §7 尚未填写 |
| 审计方短名单 | **未开始** | 商业审计与 Code4rena 尚未定 |
| 部署证据 | 待刷新 | 需确认与冻结基线一致 |

## 3. 范围增量（冻结前必须并入）

现有两份范围文档写于 Phase 2–5 之前。以下变更必须形成一份 `PHASE2C-AUDIT-ADDENDUM.md`，否则审计方会按旧代码审。

| # | 变更 | 位置 | 对应域 | 审计关注点 |
|---|---|---|---|---|
| 1 | 信封 v2 AAD 绑定 + KDF 下限 | `packages/agent-keys/src/encryption.js` | A | 原 spec 的"无 AAD / 可降迭代次数"已修复，审计方应验证修复而非重复发现；检查 AAD 字段拼接、v1 兼容分支 |
| 2 | PQC 方案元数据 | `packages/agent-keys/src/pqc.js` | A / J | `schemeId`/`schemeVersion` 进入信封 metadata 并被 AAD 覆盖；未知方案必须 fail-closed |
| 3 | v2 链派生（32B root + 域分离） | `packages/chain-adapters/src/registry.js` | F | 根→链域分离、`sha256` 归一化、v1 地址逐字节不变（golden） |
| 4 | 签名方案注册表 | `packages/chain-adapters/src/signature-schemes.js` | J（新增） | 方案分发、未知方案 fail-closed、凭据与方案不匹配拒绝 |
| 5 | 会话签名方案强制化 | `packages/chain-eth/src/smart-account.js` | J | 双凭据必须显式 `signatureScheme`；单凭据推断是否可混淆 |
| 6 | 验签器接口与 ECDSA 实现 | `contracts/solidity/src/IIntentVerifier.sol`、`EcdsaIntentVerifier.sol` | K（新增） | 接口语义、`ecrecover` 可延展性、**未接入 SmartAccount**（无新部署） |
| 7 | 结算腿 | `contracts/solidity/src/SmartAccount.sol` | G | 已在 Phase 2b 覆盖，保持 |
| 8 | 链上 ML-DSA-44 评估 | `docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md` | — | 仅文档，不含代码，不纳入代码审计 |

**旧文档需要同步修正的事实**

- `PHASE2-AUDIT-SCOPE-SPEC.md` 将"无迭代下限""metadata 未进 AAD"列为疑点——现已修复。
- 域 F 描述的是 v1 直接派生；v2 已加入域分离，二者需分别审计。
- `AUDIT-SOW-EXTERNAL.md` 的 49 / 697 应更新为 **94 / 769**，行数按冻结基线重算。

## 4. 里程碑与退出标准

| 里程碑 | 内容 | 负责人 | 产出 | 退出标准 |
|---|---|---|---|---|
| M0 内部就绪 | 补范围增量、刷新 SOW、补预算、定阻塞标准 | 维护者 + 安全负责人 | Phase 2c 附件、SOW v2、预算文档 | 四份文档评审通过 |
| M1 选商与报价 | Lot A/B 分别报价，评估商业审计与 Code4rena | 维护者 | 短名单、报价对比 | 选定审计方，预算获批 |
| M2 启动与冻结 | 签署 SOW、写死 `AUDIT_BASELINE_SHA`、交付材料 | 安全负责人 | 签署版 SOW、材料包 | 审计方确认范围与基线 |
| M3 审计执行 | 两批并行或串行执行，每周同步 | 外部审计方 | 初步发现、Critical/High PoC | 发现清单交付 |
| M4 分级与排期 | 按阻塞/非阻塞分级，指定修复 owner | 安全负责人 | 分级表、修复计划 | 阻塞项全部有 owner |
| M5 修复与回归 | 修复、补测试、CI 全绿 | 各模块 owner | 修复提交、测试 | 阻塞项关闭，CI 绿 |
| M6 复测与报告 | 同一基线复测，输出残余风险 | 外部审计方 | 报告、复测状态 | 报告签署 |
| M7 发布与披露 | 发布带审计链接的版本，更新 SECURITY/llms.txt | 发布负责人 | 新版本、公开报告 | 审计报告可公开访问 |

## 5. 目标日历（规划假设，非承诺）

| 里程碑 | 目标窗口 |
|---|---|
| M0 | 2026-12 |
| M1–M2 | 2027-01 |
| M3 | 2027-Q1 |
| M4–M5 | 2027-Q2 |
| M6–M7 | 2027-Q2 / Q3 |

实际排期以审计方可档期为准；本表不包含工作量估算。

## 6. 决策点

1. **Lot A / Lot B 合并还是分开**：分开便于并行，合并更便宜；SOW 已支持分别报价。
2. **商业审计 vs Code4rena**：`pqc.js` 注释写的是 Code4rena 计划；两者成本与公开性不同，需在 M1 前定。
3. **1.0 的阻塞门槛**：请审计方用自己的严重度模型给出"阻塞 1.0"清单，避免事后谈判。
4. **新验签器接口是否纳入**：本轮只加了接口与 ECDSA 实现，未改 SmartAccount；可作为 Lot B 的低成本附加项。
5. **链上 ML-DSA-44 是否列入下一轮**：当前只有评估文档，无代码。

## 7. 范围冻结规则

- 冻结后禁止安全相关代码变更；必须修的热修复需暂停审计并重新基线。
- 所有发现进入统一台账，标注 `blocking` / `non-blocking`、批次、修复 commit。
- 复测必须基于"冻结基线 + 修复提交"，并在报告中列出每个 finding 的状态。

## 8. 物料清单（M2 交付）

- 固定 SHA 的仓库快照与可离线运行的测试命令。
- `SECURITY_INVARIANTS.md`（不变量与测试映射）。
- `docs/SPEND-MANDATE-SPEC.md` 与规范向量。
- CI 配置（Node 18/20/22 + Foundry）。
- Base Sepolia 部署证据（合约地址、场景与拒绝交易回执）。
- 本轮新增：v1 golden 地址向量、`signatureScheme` 测试、验签器等价测试。

## 9. 立即可执行

| # | 动作 | 负责人 | 产出 | 状态 |
|---|---|---|---|---|
| 1 | 写 `PHASE2C-AUDIT-ADDENDUM.md`（§3 的 1–7 项） | 安全负责人 | 范围增量附件 | 已完成初版（2026-12-22） |
| 2 | 刷新 SOW 数字（94 / 全量 JS 用例、行数、发布版本） | 维护者 | SOW v2 | 已完成（2026-12-22） |
| 3 | 新建 `docs/governance/PROPOSAL_AUDIT_BUDGET.md` | 维护者 | 预算与 Lot 拆分 | 已完成草案（2026-12-22） |
| 4 | 确定 `AUDIT_BASELINE_SHA`（M0 结束时） | 维护者 | SOW 中的基线字段 | 已完成：`0b84e9b7132cb0a8e5f683c69a7934e1789e2313`（2026-12-22） |
| 5 | 建立 3–5 家审计方短名单 | 维护者 | 选商表 | 未开始 |

## 10. 变更记录

- 2026-12-07：初版，基于 Phase 1–6 完成后的代码与发布状态。
- 2026-12-22：M0 内部就绪推进——新增 `PHASE2C-AUDIT-ADDENDUM.md`（含 Phase 2 审计前加固明细），
  刷新 `AUDIT-SOW-EXTERNAL.md` 数字与范围，新建 `docs/governance/PROPOSAL_AUDIT_BUDGET.md` 草案；
  更新 §2 就绪度与 §9 状态。
- 2026-12-22：PR #11 已合并至 upstream `main`（merge commit `0b84e9b7132cb0a8e5f683c69a7934e1789e2313`），
  固定 `AUDIT_BASELINE_SHA` 并回填 SOW / 本文件 §1 / §2 / §9。
