# Archived: Aegis Vault 历史安全审计（NexusGenesis L1 时期，不适用于当前 aegis-vault）

> **状态：ARCHIVED（历史归档）** — 本文件原文形成于 2026-02-21，针对已归档的旧
> NexusGenesis L1 / Python-JS 钱包与 P2P 节点实现（`src/wallet/pqcWallet.js`、
> `src/node/genesisNode.js`、`ng1` 地址、P2P 握手等），**不是**当前 `aegis-vault`
> 仓库的审计报告，也不构成任何当前安全承诺或“主要问题已修复”的结论。
>
> 旧 NexusGenesis L1 已于 2026-09 退役并从本仓库剥离（零第三方用户；无经济价值）。
> 相关旧端点（`/api/v1/bootstrap/*` 等）、旧地址格式、旧依赖审计结论不再适用。

## 当前 aegis-vault 安全状态

请以本轮安全整改交付物为准：

- [SECURITY_FINAL_REPORT.md](SECURITY_FINAL_REPORT.md) — 最终结论、五问回答与生产前缺口
- [SECURITY_FIXES.md](SECURITY_FIXES.md) — P0-1 ~ P0-3、P1-1 ~ P1-5 修复前后对比
- [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) — 逐项问题、攻击条件、修复方案、残余风险
- [SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md) — 攻击测试矩阵与回归结果
- [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md) — 未解决项与环境缺口
- [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) — 不变量与源码/测试映射
- [SECURITY_GAP_ANALYSIS.md](SECURITY_GAP_ANALYSIS.md) — 仍然打开的差距（GAP-001/003/004 等）

## 当前状态摘要

- 本轮为内部安全整改：Node（878/878，含任务 6 MCP 刹车工具、任务 7 外部 KMS/HSM 签名适配器 mock 测试、任务 8 Redis Lua 跨主机账本适配器 mock 测试、任务 9/10/12/14~17 MCP 刹车认证/二次审批、pause/resume/reduce 工具、SQLite nonce 持久化、legacy opt-in、可插拔 transport 鉴权 provider、单进程限流与密钥轮换重叠、本地链时间推进冷却成功路径测试、任务 13 Redis approval nonce store 适配器 Lua VM/模拟器与 fail-closed 测试、任务 11 CI 固定工具链防回退测试；任务 18 完成 `node:sqlite` experimental 评估）与 Solidity（108/108）修复均达到 **IMPLEMENTED + TESTED（本地）**；任务 11 CI 配置已固定 Foundry v1.11.0/solc 0.8.24/Node 22.x/24.x/Rust 1.101.0，但未实际触发 GitHub Actions；任务 7 未接入真实 KMS/HSM，本地 `spawnSigner` 父进程失陷仍 NOT ADDRESSED；任务 8/13 未连接真实 Redis 服务/集群，生产持久化/故障切换未验证；任务 12/13 的 nonce 存储为 SQLite 文件（同机，`node:sqlite` experimental）与 Redis Lua 适配器（跨主机，未做真实集群验证），任务 15 仅提供 transport 鉴权 provider 接口（未实现真实 HTTP/mTLS 网关），任务 16 限流仅单进程（无分布式限流）且轮换为 env 清单运维（未接 HSM/KMS），审批人密钥托管/审批 UI 未部署；Solana Program/PDA 源码通过 23/23 Rust 单元测试但未 runtime E2E/未部署（仍 `off-chain-soft`）；
  工具链为 pinned solc 0.8.24 + 临时 Foundry v1.11.0、临时 MSYS2 MinGW + Rust GNU 工具链（CI 需固定）；外部独立评审未完成。
- **不得**将当前 aegis-vault 状态表述为 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
- 历史问题编号 SEC-001 ~ SEC-011 及其“已修复/进行中”标记仅用于旧 L1 代码历史追溯；
  如需保留原文，请查阅 git 历史提交（`git log -- SECURITY_AUDIT.md`）。
