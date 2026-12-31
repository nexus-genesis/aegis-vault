# Status — Aegis Vault

> 更新日期：2026-12-30（安全整改分支 `security/p0-remediation`；任务 3~11 已推送 `origin/security/p0-remediation`，任务 12~19 为本地提交）
> 前身为 `nexusgenesis-agent-keys`；旧 NexusGenesis L1 已归档，不属于本仓库。

## 状态口径（五级）

`SPECIFIED` → `IMPLEMENTED` → `TESTED` → `SECURITY-REVIEWED` → `PRODUCTION-READY`

- 本仓库当前最高只达到 **TESTED（Node 本地 + Solidity 本地）**；**尚未**达到 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
- Solidity 已用 pinned solc 0.8.24 编译、Foundry v1.11.0 执行 **122/122 测试通过**（含 P1-3 白名单专项 3 个、任务 4 根身份注册表 11 个、任务 19 强制根绑定/根撤销级联 14 个）；工具链未全局安装/未提交，CI 需固定版本。
- 基线 29 个 Node 陈旧 artifact 失败已通过重建 artifact 全部消除：Node **881/881 pass**（含根目录 CI pin 测试 1、任务 12 nonce 存储测试 1、任务 13 Redis nonce 测试 4、任务 14~17 刹车默认 fail-closed/transport 鉴权/限流轮换/冷却成功集成测试 5、任务 19 根绑定本地链 E2E 3）。

## 模块状态

| 领域 | 包 / 路径 | 主要源码 | 测试入口 | 当前状态 |
|---|---|---|---|---|
| PQC 密钥 / 托管 / takeover | `packages/agent-keys`（`aegis-vault`） | `src/pqc.js`、`src/signer.js`、`src/external-signer.js`、`src/takeover.js` | `test/*.test.js`（184 tests / 184 pass） | **TESTED**（任务 7 新增外部 KMS/HSM 签名适配器 + HTTP provider，mock 测试；本地 `spawnSigner` 父进程完全失陷仍 NOT ADDRESSED，真实 KMS/HSM 未接入，见残余风险） |
| CLI / 本地 MCP | `packages/agent-keys-cli`、`agent-keys-mcp` | `src/*` | 无 `test` 脚本 | **IMPLEMENTED**（未测试） |
| Agent SDK | `packages/agent-sdk` | `src/*` | `test/*.test.js`（108 / 108） | **TESTED** |
| EVM 链适配 / SmartAccount | `packages/chain-eth` | `src/smart-account.js`、`src/chain-connection.js`、`src/root-identity.js`、`contracts/solidity/src/SmartAccount.sol`、`contracts/solidity/src/RootIdentityRegistry.sol` | `test/*.test.js`（111 / 111）；`forge test`（122 / 122） | JS + Solidity 均 **TESTED**（ChainConnection 特权操作先审计后广播；根身份方案 B 独立注册表 + 链下 PQC 记录；任务 19 `SmartAccount.bindRootRegistry` 后强制根绑定注册、执行实时校验根 active、permissionless `cascadeRootRevocation` 物化撤销；链上不验 ML-DSA、受信 `registryKey`、未绑定旧部署仍 legacy） |
| Solana / 多链适配 | `packages/chain-sol`、`chain-adapters`、`contracts/solana/aegis-guard` | `src/sol.js`、`src/*`、`Rust src/{state,policy,lib}.rs` | 7 / 7、17 / 17；Rust `cargo test` 23 / 23 | **TESTED**；Solana 仍为链下软约束，Program/PDA 源码 + Rust 单测已实现但未部署/未 runtime E2E，`CHAIN_SECURITY_MODEL` 仍 `off-chain-soft` |
| x402 支付护栏（P0-2/P0-3/P1-3） | `packages/guardrail-x402` | `src/index.js`、`src/redis-ledger.js` | `test/*.test.js`（72 / 72） | **TESTED**（同机多进程 SQLite 共享账本；任务 8 新增跨主机 Redis Lua 原子账本适配器，用本地 Lua VM + 内存 Redis 模拟器测试，未连接真实 Redis 服务/集群） |
| AP2 证据绑定（P0-1） | `packages/guardrail-ap2` | `src/index.js` | 23 / 23 | **TESTED** |
| Spend Mandate | `packages/guardrail-mandate` | `src/index.js` | 28 / 28 | **TESTED** |
| ERC-8004 / 支付扫描 | `packages/registry-8004`、`agent-payment-scan` | `src/*` | 15 / 15、6 / 6 | **TESTED** |
| MCP 服务 / 审计完整性（P1-5） | `mcp-server`（`aegis-agent-mcp`） | `src/server.js`、`src/audit-log.js`、`src/audit-anchor.js`、`src/audit-collector.js`、`src/brake-approval.js`、`src/brake-nonce-store.js`、`src/chain-state-store.js` | `test/*.test.js`（309 / 309；审计/轮转+刹车工具 105 / 105） | **TESTED**（生产启动 preflight 强制审计配置 + 刹车保护配置；任务 6 新增 revoke/freeze/unfreeze 工具；任务 9 调用方 token 认证 + 独立审批人单次签名二次审批；任务 10 补齐 pause/resume/emergency_reduce_limit 工具；任务 12 SQLite 同机 nonce 存储；任务 13 Redis Lua 跨主机 nonce 存储（file/redis 恰好其一）；任务 14 默认所有 profile（含 local）强制认证+审批，local legacy 改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in；任务 15 可插拔 `MCP_BRAKE_CALLER_AUTH_MODE=transport` provider（拒绝工具参数 callerToken，缺 provider/未认证 fail-closed）；任务 16 每调用方单进程固定窗口限流 + 审批人/callerToken 轮换重叠 env；任务 17 本地链时间推进 pause/resume、freeze/unfreeze 冷却结束成功路径集成测试；任务 18 `node:sqlite` experimental 依赖评估（隔离+fail-closed+Node 22/24 CI，保留为同机参考适配器）；残余：真实 Redis 集群/真实 HTTP-mTLS 网关/分布式限流/HSM-KMS 自动轮换/审批人密钥托管与审批 UI 未完成；锚定服务生产部署仍需配置） |
| CI 工具链 / 全量回归 | `.github/workflows/ci.yml`、`test/ci-toolchain-pins.test.js` | `.github/workflows/ci.yml`、根 `package.json` | 根 pin 测试 1 / 1 | **TESTED（本地配置+防回退测试）**：Foundry v1.11.0 + solc 0.8.24、Node 22.x/24.x、Rust 1.101.0 + `cargo test --locked`、`security/**` 触发、全量 `npm test`；**未实际触发 GitHub Actions**，首次真实 CI 运行待确认 |

## 安全整改状态

- 已完成的整改与攻击测试证据见：
  - [SECURITY_FINAL_REPORT.md](SECURITY_FINAL_REPORT.md)（最终结论与五问）
  - [SECURITY_FIXES.md](SECURITY_FIXES.md)（修复前后对比）
  - [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md)（逐项发现/修复/测试）
  - [SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md)（测试矩阵与回归）
  - [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md)（未解决项/生产前缺口）
  - [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md)（不变量与测试映射）
- 全量回归：Node **881 / 881 pass**（含 CI pin、任务 12 SQLite nonce、任务 13 Redis nonce 4、任务 14~17 默认 fail-closed/transport 鉴权/限流轮换/冷却成功 5、任务 19 根绑定 E2E 3）；Solidity **122 / 122 pass**；Rust Solana `aegis-guard` **23 / 23 pass**（仅纯逻辑，用临时 MSYS2 MinGW + Rust GNU 工具链；未 runtime E2E）；`test:guardrail-examples` 6/6 pass。CI 配置已固定工具链并新增防回退测试，但本轮未实际触发 GitHub Actions。

## Known open gaps

见 [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md) 与 [SECURITY_GAP_ANALYSIS.md](SECURITY_GAP_ANALYSIS.md)。关键未解决项：

- Signer 父进程完全失陷：任务 7 已实现外部 KMS/HSM 签名适配器（`external-signer.js` / HTTP provider，无 envelope/password/私钥入进程，本地验签 fail-closed），但仅 mock 测试、**未接入真实 KMS/HSM/部署 IAM 与密钥策略**；本地 `spawnSigner` 仍传 envelope+password，父进程完全失陷为 `NOT ADDRESSED`，R-P1-1 仍打开。
- PQC 根身份方案 B（链下 ML-DSA 记录签名/验签 + 独立 `RootIdentityRegistry` 注册/轮换/撤销）与任务 19 的 SmartAccount 强制根绑定/根撤销运行时与物化级联（`bindRootRegistry` 后 legacy 注册禁用、`registerRootBoundSession` 要求根 active + 地址一致、`executeFromAgent` 实时拒绝失效根、permissionless `cascadeRootRevocation`/分页版）已实现并本地测试；但链上不验证 ML-DSA（受信 `registryKey` 清单）、不证明 ETH 地址由公钥确定性派生、未调用 `bindRootRegistry` 的既有部署仍为 legacy/unbound 需迁移、JS 模拟引擎与 MCP `smart_account_setup` 默认部署路径未接入根绑定；链上 PQC 验签仍未实现（见 `docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md` §5.3/§5.4）。
- ~~Solidity 白名单改动未编译验证；94 个合约测试未执行~~ → 已解决（122/122 pass，含 P1-3 专项 3、根身份注册表 11、任务 19 根绑定/级联 14）。
- Solana Program/PDA 源码与 Rust 单元测试已完成（任务 5），但未构建 SBF、未在 Solana runtime/validator 端到端验证、未部署（占位 Program ID）；`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`，Solana 当前仍按链下软约束对待。
- 同机多进程预算账本已由 `createSqliteSpendLedger` 覆盖；任务 8 新增跨主机 Redis Lua 原子账本适配器 `createRedisSpendLedger`（状态机/幂等/并发不超卖/任意精度/guardrail 集成，7 个测试用本地 Lua VM + 内存 Redis 模拟器通过），但**未连接真实 Redis 服务/集群**做集成、持久化与故障切换验证，生产前仍需真实 Redis 演练；ChainConnection 链上特权操作审计与生产审计配置 preflight 已完成；任务 6 已补 `mcp-server` revoke/freeze/unfreeze 工具入口；任务 9~17 已补调用方 `callerToken` 认证 + 独立审批人单次 EIP-191 签名二次审批 + `pause`/`resume`/`emergency_reduce_limit` 工具 + 审批 nonce 同机 SQLite（`MCP_BRAKE_NONCE_STORE_FILE`）与跨主机 Redis Lua（`MCP_BRAKE_NONCE_STORE_REDIS_URL`）共享存储，生产严格 preflight 要求二者恰好配置其一；任务 14 默认所有 profile（含 local）强制认证+审批，仅显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 且满足本地条件才回退 legacy 单控；任务 15 提供 `MCP_BRAKE_CALLER_AUTH_MODE=transport` 可插拔鉴权 provider；任务 16 增加单进程每调用方限流与审批人/callerToken 轮换重叠 env；任务 17 用本地链时间推进验证 resume/unfreeze 冷却结束成功路径；任务 18 完成 node:sqlite 评估。残余：真实 Redis 集群集成、真实 HTTP/mTLS 网关与注入、分布式限流、HSM/KMS 自动轮换、审批人密钥托管/审批 UI 未完成，无上述存储配置时（仅显式 legacy 本地模式）退回进程内存；多实例审计集中存储、生产锚定部署/密钥托管未完成；真实测试网时间/gas/多节点确认验证未完成。
- 外部独立安全评审（Phase 2 audit）尚未完成报告；不得将当前状态表述为 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
