# Status — Aegis Vault

> 更新日期：2026-12-30（安全整改分支 `security/p0-remediation`；任务 3~11 已推送 `origin/security/p0-remediation`，任务 12~14 为本地提交）
> 前身为 `nexusgenesis-agent-keys`；旧 NexusGenesis L1 已归档，不属于本仓库。

## 状态口径（五级）

`SPECIFIED` → `IMPLEMENTED` → `TESTED` → `SECURITY-REVIEWED` → `PRODUCTION-READY`

- 本仓库当前最高只达到 **TESTED（Node 本地 + Solidity 本地）**；**尚未**达到 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
- Solidity 已用 pinned solc 0.8.24 编译、Foundry v1.11.0 执行 **108/108 测试通过**（含 P1-3 白名单专项 3 个、任务 4 根身份注册表 11 个）；工具链未全局安装/未提交，CI 需固定版本。
- 基线 29 个 Node 陈旧 artifact 失败已通过重建 artifact 全部消除：Node **874/874 pass**（含根目录 CI pin 测试 1、任务 12 nonce 存储测试 1、任务 13 Redis nonce 测试 4、任务 14 默认 fail-closed/legacy opt-in 测试 1）。

## 模块状态

| 领域 | 包 / 路径 | 主要源码 | 测试入口 | 当前状态 |
|---|---|---|---|---|
| PQC 密钥 / 托管 / takeover | `packages/agent-keys`（`aegis-vault`） | `src/pqc.js`、`src/signer.js`、`src/external-signer.js`、`src/takeover.js` | `test/*.test.js`（184 tests / 184 pass） | **TESTED**（任务 7 新增外部 KMS/HSM 签名适配器 + HTTP provider，mock 测试；本地 `spawnSigner` 父进程完全失陷仍 NOT ADDRESSED，真实 KMS/HSM 未接入，见残余风险） |
| CLI / 本地 MCP | `packages/agent-keys-cli`、`agent-keys-mcp` | `src/*` | 无 `test` 脚本 | **IMPLEMENTED**（未测试） |
| Agent SDK | `packages/agent-sdk` | `src/*` | `test/*.test.js`（108 / 108） | **TESTED** |
| EVM 链适配 / SmartAccount | `packages/chain-eth` | `src/smart-account.js`、`src/chain-connection.js`、`src/root-identity.js`、`contracts/solidity/src/SmartAccount.sol`、`contracts/solidity/src/RootIdentityRegistry.sol` | `test/*.test.js`（108 / 108）；`forge test`（108 / 108） | JS + Solidity 均 **TESTED**（ChainConnection 特权操作先审计后广播；根身份方案 B 独立注册表 + 链下 PQC 记录，链上不验 ML-DSA、受信 `registryKey`） |
| Solana / 多链适配 | `packages/chain-sol`、`chain-adapters`、`contracts/solana/aegis-guard` | `src/sol.js`、`src/*`、`Rust src/{state,policy,lib}.rs` | 7 / 7、17 / 17；Rust `cargo test` 23 / 23 | **TESTED**；Solana 仍为链下软约束，Program/PDA 源码 + Rust 单测已实现但未部署/未 runtime E2E，`CHAIN_SECURITY_MODEL` 仍 `off-chain-soft` |
| x402 支付护栏（P0-2/P0-3/P1-3） | `packages/guardrail-x402` | `src/index.js`、`src/redis-ledger.js` | `test/*.test.js`（72 / 72） | **TESTED**（同机多进程 SQLite 共享账本；任务 8 新增跨主机 Redis Lua 原子账本适配器，用本地 Lua VM + 内存 Redis 模拟器测试，未连接真实 Redis 服务/集群） |
| AP2 证据绑定（P0-1） | `packages/guardrail-ap2` | `src/index.js` | 23 / 23 | **TESTED** |
| Spend Mandate | `packages/guardrail-mandate` | `src/index.js` | 28 / 28 | **TESTED** |
| ERC-8004 / 支付扫描 | `packages/registry-8004`、`agent-payment-scan` | `src/*` | 15 / 15、6 / 6 | **TESTED** |
| MCP 服务 / 审计完整性（P1-5） | `mcp-server`（`aegis-agent-mcp`） | `src/server.js`、`src/audit-log.js`、`src/audit-anchor.js`、`src/audit-collector.js`、`src/brake-approval.js`、`src/brake-nonce-store.js`、`src/chain-state-store.js` | `test/*.test.js`（305 / 305；审计/轮转+刹车工具 101 / 101） | **TESTED**（生产启动 preflight 强制审计配置 + 刹车保护配置；任务 6 新增 revoke/freeze/unfreeze 工具；任务 9 调用方 token 认证 + 独立审批人单次签名二次审批；任务 10 补齐 pause/resume/emergency_reduce_limit 工具；任务 12 审批 nonce 同机持久化/共享存储 `MCP_BRAKE_NONCE_STORE_FILE` SQLite；任务 13 跨主机 `MCP_BRAKE_NONCE_STORE_REDIS_URL` Redis Lua 单 key ZSET 原子唯一消费 + 过期清理 + 键 TTL + fail-closed，生产严格 preflight 要求 file/redis 恰好配置其一；任务 14 默认所有 profile（含 local）强制认证+审批，local legacy 单控改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in；残余：真实 Redis 集群集成/持久化/故障切换未验证、callerToken 走工具参数、审批人密钥托管/审批 UI/轮换/限流未部署；锚定服务生产部署仍需配置） |
| CI 工具链 / 全量回归 | `.github/workflows/ci.yml`、`test/ci-toolchain-pins.test.js` | `.github/workflows/ci.yml`、根 `package.json` | 根 pin 测试 1 / 1 | **TESTED（本地配置+防回退测试）**：Foundry v1.11.0 + solc 0.8.24、Node 22.x/24.x、Rust 1.101.0 + `cargo test --locked`、`security/**` 触发、全量 `npm test`；**未实际触发 GitHub Actions**，首次真实 CI 运行待确认 |

## 安全整改状态

- 已完成的整改与攻击测试证据见：
  - [SECURITY_FINAL_REPORT.md](SECURITY_FINAL_REPORT.md)（最终结论与五问）
  - [SECURITY_FIXES.md](SECURITY_FIXES.md)（修复前后对比）
  - [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md)（逐项发现/修复/测试）
  - [SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md)（测试矩阵与回归）
  - [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md)（未解决项/生产前缺口）
  - [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md)（不变量与测试映射）
- 全量回归：Node **874 / 874 pass**（含 CI pin、任务 12 SQLite nonce 测试、任务 13 Redis nonce Lua/预检/fail-closed 测试 4、任务 14 默认 fail-closed/legacy opt-in 测试 1）；Solidity **108 / 108 pass**；Rust Solana `aegis-guard` **23 / 23 pass**（仅纯逻辑，用临时 MSYS2 MinGW + Rust GNU 工具链；未 runtime E2E）；`test:guardrail-examples` 6/6 pass。CI 配置已固定工具链并新增防回退测试，但本轮未实际触发 GitHub Actions。

## Known open gaps

见 [SECURITY_RESIDUAL_RISKS.md](SECURITY_RESIDUAL_RISKS.md) 与 [SECURITY_GAP_ANALYSIS.md](SECURITY_GAP_ANALYSIS.md)。关键未解决项：

- Signer 父进程完全失陷：任务 7 已实现外部 KMS/HSM 签名适配器（`external-signer.js` / HTTP provider，无 envelope/password/私钥入进程，本地验签 fail-closed），但仅 mock 测试、**未接入真实 KMS/HSM/部署 IAM 与密钥策略**；本地 `spawnSigner` 仍传 envelope+password，父进程完全失陷为 `NOT ADDRESSED`，R-P1-1 仍打开。
- PQC 根身份方案 B（链下 ML-DSA 记录签名/验签 + 独立 `RootIdentityRegistry` 注册/轮换/撤销）已实现并测试；但链上不验证 ML-DSA（受信 `registryKey` 清单）、不证明 ETH 地址由公钥确定性派生、`SmartAccount` 未强制 session 地址等于记录地址、根撤销不自动撤销已注册会话；链上 PQC 验签仍未实现（见 `docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md` §5.3）。
- ~~Solidity 白名单改动未编译验证；94 个合约测试未执行~~ → 已解决（108/108 pass，含 P1-3 专项 3 与根身份注册表 11）。
- Solana Program/PDA 源码与 Rust 单元测试已完成（任务 5），但未构建 SBF、未在 Solana runtime/validator 端到端验证、未部署（占位 Program ID）；`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`，Solana 当前仍按链下软约束对待。
- 同机多进程预算账本已由 `createSqliteSpendLedger` 覆盖；任务 8 新增跨主机 Redis Lua 原子账本适配器 `createRedisSpendLedger`（状态机/幂等/并发不超卖/任意精度/guardrail 集成，7 个测试用本地 Lua VM + 内存 Redis 模拟器通过），但**未连接真实 Redis 服务/集群**做集成、持久化与故障切换验证，生产前仍需真实 Redis 演练；ChainConnection 链上特权操作审计与生产审计配置 preflight 已完成；任务 6 已补 `mcp-server` revoke/freeze/unfreeze 工具入口；任务 9/10/12/13/14 已补调用方 `callerToken` 认证 + 独立审批人单次 EIP-191 签名二次审批 + `pause`/`resume`/`emergency_reduce_limit` 工具 + 审批 nonce 同机 SQLite（`MCP_BRAKE_NONCE_STORE_FILE`）与跨主机 Redis Lua（`MCP_BRAKE_NONCE_STORE_REDIS_URL`）共享存储，生产严格 preflight 要求二者恰好配置其一；任务 14 默认所有 profile（含 local）强制认证+审批，仅显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 且满足本地条件才回退 legacy 单控；残余：真实 Redis 集群集成、transport/mTLS 鉴权、审批限流/密钥轮换、审批人密钥托管/审批 UI 未部署，无上述存储配置时（仅显式 legacy 本地模式）退回进程内存；多实例审计集中存储、生产锚定部署/密钥托管未完成，resume/unpause 冷却结束后的成功路径需时间推进集成测试。
- 外部独立安全评审（Phase 2 audit）尚未完成报告；不得将当前状态表述为 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
