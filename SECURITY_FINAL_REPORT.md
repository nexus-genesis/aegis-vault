# SECURITY_FINAL_REPORT — Agent 支付系统安全整改最终报告

> 日期：2026-12-30
> 仓库：`aegis-vault`
> 分支：`security/p0-remediation`（任务 3~11 已推送 `origin/security/p0-remediation`；任务 12~19 为本地提交）
> 范围：只在 `aegis-vault` 整改；`NexusGenesis` 视为归档旧主线，未修改
> 状态口径：严格区分 `SPECIFIED / IMPLEMENTED / TESTED / SECURITY-REVIEWED / PRODUCTION-READY`；本轮最多达到 **TESTED（Node 本地 + Solidity 本地）**，**未**宣称生产可用

## 1. 执行摘要

本轮按《Agent 支付系统安全整改任务书 V1.0》完成四轮修复、第五轮全量回归与后续任务 1~19，覆盖 P0-1（AP2）、P0-2（x402）、P0-3（预算并发/状态机 + 任务 8 Redis 跨主机账本适配器）、P1-1（Signer 威胁模型 + 任务 7 外部 KMS/HSM 签名适配器）、P1-2（PQC 根身份记录方案 B + 任务 19 SmartAccount 强制根绑定/根撤销级联）、P1-3（白名单 fail-closed）、P1-4（EVM/Solana 安全等级 + 任务 5 Solana Program/PDA 源码）、P1-5（审计日志完整性 + 任务 6 MCP 刹车工具入口 + 任务 9 调用方认证/二次审批 + 任务 10 pause/resume/emergency_reduce_limit 工具 + 任务 12 SQLite nonce 同机持久化 + 任务 13 Redis Lua 跨主机 nonce 存储 + 任务 14 local legacy 单控改显式 opt-in + 任务 15 transport 可插拔鉴权 + 任务 16 单进程限流/密钥轮换重叠 + 任务 17 冷却结束成功路径时间推进集成测试 + 任务 18 node:sqlite 评估）与任务 11 CI 固定工具链配置。

核心结果：
- 新增攻击/验收测试 **156 个**（原 66 + 任务 2 共享账本 5 + 任务 3 链上审计/配置 9 + 任务 4 PQC 根身份 16 + 任务 6 MCP 刹车工具 7 + 任务 7 外部 KMS/HSM 适配 8 + 任务 8 Redis 跨主机账本 7 + 任务 9/10 MCP 刹车认证/二次审批及补充工具 10 + 任务 11 CI 工具链 pin 1 + 任务 12 nonce 存储 1 + 任务 13 Redis nonce store 4 + 任务 14 默认 fail-closed/legacy opt-in 1 + 任务 15 transport 鉴权 2 + 任务 16 限流/轮换 1 + 任务 17 冷却成功路径 1 + 任务 19 根绑定 17（Solidity 14 + chain-eth 3）；除早期 P1-2 文档评估外，其余以攻击/验收用例覆盖并通过）；另有任务 5 Rust Solana Program 单元测试 **23 个**。
- 全量 Node 测试从基线 **750 tests / 721 pass / 29 fail** 变为 **881 tests / 881 pass / 0 fail**；通过 pinned solc 0.8.24 重建 artifact 后，基线 29 个陈旧 artifact 失败全部消除。
- Solidity 合约测试（Foundry v1.11.0 临时二进制 + solc 0.8.24）：**122/122 pass**（原 94 + P1-3 白名单专项 3 + P1-2 根身份注册表 11 + 任务 19 根绑定/级联 14；含 fuzz）。
- Rust Solana Program 测试（`aegis-guard-solana`，临时 MSYS2 MinGW + Rust GNU 工具链）：**23/23 pass**（仅纯逻辑/指令编码/PDA 确定性；未做 Solana runtime E2E、未构建 SBF、未部署）。
- 未删除/篡改任何原有失败测试；未真实链上支付/部署；未提交 `main`；任务 3~11 已推送 `origin/security/p0-remediation`，任务 12~19 为本地提交。
- 主要未解决项：Signer 父进程完全失陷（不实声明已纠正但未防护）、Solana Program 未部署/未 runtime 验证因此仍为链下软约束、链上 PQC 验签未实现（根身份注册表为受信管理员清单 + 链下 PQC 签名声明，不证明公钥确定性派生；任务 19 已使绑定 registry 的 SmartAccount 强制根绑定与运行时/物化级联，但未绑定旧部署仍 legacy、MCP/JS 默认路径未接线）、真实 Redis/KMS/HSM/CI 环境验证未完成、外部独立评审未完成；同机/跨主机共享账本适配器、MCP SQLite/Redis nonce 适配器、审计生产链路与 MCP 刹车工具入口、方案 B 根身份记录/轮换/撤销、任务 19 根绑定/级联与 Solana Program/PDA 源码已完成（本地测试口径）。

## 2. 范围与约束确认

- 仅在 `D:\trae_projects\aegis-vault` 修改；`NexusGenesis` 工作区原有变更/敏感文件未被触碰。
- 工具链：pinned solc 0.8.24 下载至 gitignored `contracts/solidity/bin/`；Foundry v1.11.0 临时下载至系统 temp 执行；两者均未提交仓库/未全局安装，CI 需固定相同版本。
- 所有提交在 `security/p0-remediation` 分支完成：`ced454d` → `98f2e43` → `a07db38` → `8167cac` → `49462ee` → `d2eddd5` → `c3b60f0` → `decc93c`（Contracts/P1-3）→ `e59ad83`（任务 2）→ `ec709cf`（任务 3）→ `c0c03fe`（任务 4）→ `51d5a51`（任务 5）→ `a42f942`（任务 6）→ `00d0c3a`（任务 7；以上均已推送）→ `5811652`（任务 8）→ `a0e2c3e`（任务 9）→ `bea27e1`（任务 10）→ `e4581d0`（任务 11；以上均已推送）→ `9b2989c`（任务 12；本地未推送）→ `6c1d640`（任务 13；本地未推送）→ 任务 14 本地提交（未推送）→ 任务 15~18 本地提交（未推送）→ 任务 19 本地提交（未推送）。
- 未改生产密钥、部署配置、RPC/链上环境。

## 3. 交付文档

| 文档 | 内容 |
|---|---|
| `SECURITY_BASELINE.md` | 整改前基线、环境缺口、29 个基线失败定位 |
| `SECURITY_FINDINGS.md` | P0-1、P0-2、P0-3、P1-1 ~ P1-5 的问题/攻击条件/修复/测试/残余风险 |
| `SECURITY_TEST_REPORT.md` | 各轮测试矩阵与修改前失败/修改后通过证据 |
| `SECURITY_INVARIANTS.md` | 不变量与实现/测试映射（已补 P1-3 白名单语义、P1-1 已知风险、P1-5 映射） |
| `SECURITY_FIXES.md` | 修改前后对比、文件、提交、状态总表 |
| `SECURITY_RESIDUAL_RISKS.md` | 残余风险/未解决项/生产前缺口 |
| `SECURITY_FINAL_REPORT.md` | 本文件：最终结论与五问回答 |

专项评估文档：
- `docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md`
- `docs/security/CHAIN-ENFORCEMENT-MATRIX.md`

## 4. 最终回归结果（第五轮）

### 4.1 Node 全量（`npm test`，根目录）

| Workspace | Tests | Pass | Fail | 说明 |
|---|---:|---:|---:|---|
| `aegis-vault`（agent-keys） | 184 | 184 | 0 | 含 P1-1 新增 4 + 任务7 8 |
| `aegis-agent-payment-scan` | 6 | 6 | 0 | — |
| `aegis-agent-sdk` | 108 | 108 | 0 | — |
| `aegis-chain-adapters` | 17 | 17 | 0 | — |
| `aegis-chain-eth` | 111 | 111 | 0 | 含 P1-3/P1-4 5 + P1-5 2 + 任务3 4 + 任务4 5 + 任务19 3 |
| `aegis-chain-sol` | 7 | 7 | 0 | 含 P1-4 1 |
| `aegis-guardrail-ap2` | 23 | 23 | 0 | 含 P0-1 10 |
| `aegis-guardrail-mandate` | 28 | 28 | 0 | — |
| `aegis-guardrail-x402` | 72 | 72 | 0 | 含 P0-2 15 + P0-3 11 + P1-3 4 + 任务2 5 + 任务8 7 |
| `aegis-erc8004` | 15 | 15 | 0 | — |
| `aegis-agent-mcp`（mcp-server） | 309 | 309 | 0 | 含 P1-5 14 + 任务3 5 + 任务6 7 + 任务9/10/12/14~17 16 + 任务13 4 |
| 其他 + root（含任务 11 CI pin） | 1 | 1 | 0 | 根目录 `test/ci-toolchain-pins.test.js` |
| **合计** | **881** | **881** | **0** | 全绿 |

- `packages/agent-keys-cli` / `packages/agent-keys-mcp` 无 `test` 脚本（`--if-present` 跳过）。
- `npm run test:guardrail-examples`：**6/6 PASS**（airook/jarvisclaw/langston/logicnodes/octodamus/stratalize）。
- 审计/轮转子集专项：**73/73 pass**（hashchain 11 + collector 16 + anchor 21 + P1-5 14 + metrics-sprint7 11）。

### 4.2 Solidity 合约

- **已执行并通过**：9 个 `.t.sol`（原 6 个 + 新增 `WhitelistFailClosed.t.sol` + 任务 4 `RootIdentityRegistry.t.sol` + 任务 19 `RootBoundSmartAccount.t.sol`）、**122 个测试全部通过**（Forge v1.11.0 + solc 0.8.24，via_ir=true、optimizer 200、evm paris；含 fuzz 256 runs）。
- P1-3 对 `contracts/solidity/src/SmartAccount.sol` 的白名单 fail-closed 改动已编译并验证：空字符串/地址数组拒绝、字符串/地址维度 `"*"` 显式开放。
- P1-2 任务 4 新增独立 `RootIdentityRegistry.sol`（不改 `SmartAccount`）：注册/轮换/撤销/权限/时间窗 11 个测试通过。
- P1-2 任务 19 在 `SmartAccount.sol` 新增 `bindRootRegistry`（一次性不可更换）、`registerRootBoundSession`（根 active + 地址一致）、`executeFromAgent` 实时根校验、permissionless 幂等 `cascadeRootRevocation`/分页版；新增 14 个合约测试通过；既有 8 个 `new SmartAccount` 测试未改仍通过。
- 29 个 Node 基线失败已通过 pinned solc 0.8.24 重建 `contracts/solidity/out/` artifact 消除；artifact 在 `.gitignore` 中，CI 必须固定 solc/Foundry 版本重建后再跑测试。

## 5. 任务书五问回答

### Q1：哪些安全问题存在？
- **P0**：AP2 Mandate 可覆盖授权金额/替换币种资产收款人链且明细不校验；x402 快照与实际结算未绑定、签名窗口 payment 可被篡改、重复结算；日预算并发双花、无状态机/幂等/重启持久化/失败回收。
- **P1**：Signer Worker 威胁模型过度声明且错误可能回显/遗留进程；PQC 根身份与链上地址关系无评估；空白名单/缺失白名单在 JS 与 Solidity 均 fail-open；EVM/Solana 安全等级不对称且无机器可读声明；审计缺唯一事件 ID/关联字段/重复与顺序防护、写失败静默、多实例断链、尾部截断检测不足、撤销冻结无审计。
- **基线环境问题（第五轮已处理）**：pinned solc 0.8.24 重建 artifact 消除 29 个既有失败；Foundry v1.11.0 临时执行 97 个合约测试全绿；仍无覆盖率工具。

### Q2：哪些已修复？
- P0-1、P0-2、P0-3：已实现并通过攻击测试（Node）；任务 2 补充 SQLite 多进程共享预算账本适配器（同机/共享卷），多进程日额度与幂等测试通过；任务 8 补充跨主机 Redis Lua 原子账本适配器 `createRedisSpendLedger`（单 key 状态 + 服务端原子 `EVAL`，任意精度金额，fail-closed，7 个测试用真实 Lua VM + 内存 Redis 模拟器验证），但**未连接真实 Redis 服务/集群**，生产集成仍待验证。
- P1-1：已纠正威胁模型/脱敏/进程清理/审计诚实标注；任务 7 新增外部 KMS/HSM 签名适配器（`external-signer.js`，无 envelope/password/私钥入进程、HTTP provider TLS/token、本地验签 fail-closed，8 个 mock 测试通过），但**未接入真实 KMS/HSM**；本地 `spawnSigner` 父进程完全失陷仍**未解决**，R-P1-1 仍打开。
- P1-2：第一轮完成评估文档；任务 4 按方案 B 实现链下 `RootIdentityRecord` ML-DSA 签名/验签 + 独立链上 `RootIdentityRegistry` 注册/轮换/撤销；任务 19 在 `SmartAccount` 新增 `bindRootRegistry`（owner、一次性不可更换）、`registerRootBoundSession`（要求根 active 且 `record.ethAddress == agentEvmAddress`，绑定后 legacy `registerSession` 拒绝）、`executeFromAgent` 实时校验根 active/地址一致（根撤销/轮换/过期即时 `RootBindingInactive`，`sessionMaxLoss=0`）、permissionless 幂等 `cascadeRootRevocation` 及分页版物化 `revoked`；`ChainConnection` 新增对应方法与只读包装，`DeploySmartAccount.s.sol` 必填 `ROOT_REGISTRY_ADDR` 并绑定。诚实边界：未调用 `bindRootRegistry` 的旧部署仍为 legacy/unbound 需迁移；绑定后既有未绑定根会话 fail-closed；链上不验证 ML-DSA，注册表由受信 `registryKey` 管理；记录是 PQC 根私钥持有者签名的地址声明，不证明公钥确定性派生；物化 revoked 需有人调用级联（执行路径已实时拒绝）；JS 模拟引擎与 MCP `smart_account_setup` 默认部署路径未接入；协议/ABI/存储变更需独立评审与真实测试网验证。
- P1-3：JS 侧（x402/chain-eth）与 Solidity 合约均已修复并测试（合约 3 个专项用例通过）。
- P1-4：已导出 `CHAIN_SECURITY_MODEL` 与矩阵文档；任务 5 新增 Solana `aegis-guard` Program/PDA 源码与 Rust 单元测试（23/23），但未 runtime E2E/未部署，`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`，**Solana 链上强制尚未生效**。
- P1-5：事件 ID/时间/Agent/授权/交易 ID/序号/hash 链、重复与乱序检测、写失败 fail-closed、多实例文件锁、checkpoint+外部锚定 `strictTail` 截断检测、备份恢复测试、SmartAccount 内存路径 + ChainConnection 链上广播路径特权操作审计、生产审计配置启动 preflight、任务 6 的 MCP revoke/freeze/unfreeze 刹车工具入口（角色签名校验 + 广播前审计 fail-closed + 会话 revoked 元数据持久化）、任务 9 的 MCP 刹车调用方 `callerToken` 常量时间认证 + 独立审批人单次 EIP-191 签名二次审批（参数绑定/TTL 上限/防重放/审批人不得等于 owner/emergency/生产严格启动 preflight/审计记录 callerId+approvalNonce）均已实现并测试。任务 10 补齐 `smart_account_pause` / `smart_account_resume` / `smart_account_emergency_reduce_limit` 工具（同一认证+审批+审计包装；reduce 审批绑定 sessionId 与 maxPerTx/maxDaily params，reduce-only 由合约 `SelfEscalationRejected` 强制）。任务 12 已补审批 nonce 同机持久化/共享存储 `MCP_BRAKE_NONCE_STORE_FILE`（SQLite `BEGIN IMMEDIATE` 唯一消费 + 过期清理 + fail-closed；生产严格 preflight 强制要求，覆盖同机多实例/重启防重放）；任务 13 已补跨主机 `MCP_BRAKE_NONCE_STORE_REDIS_URL`（服务端 Lua 单 key ZSET 原子唯一消费 + 过期清理 + 键 TTL + `ioredis` fail-closed；`consumeBrakeApprovalNonce`/`authorizeBrakeCall` 改异步并接入 6 个处理器；生产 preflight 要求 file/redis URL 恰好配置其一、非法 URL 拒绝且不回显 URL）。任务 14 将 local legacy 单控改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in：默认所有 profile（含 local）强制认证+审批，仅显式 opt-in 且本地非生产严格、无任何保护 env 时允许回退 legacy；任务 15 增加 `MCP_BRAKE_CALLER_AUTH_MODE=transport` 可插拔鉴权 provider（拒绝工具参数 callerToken、缺 provider/未认证 fail-closed）；任务 16 增加单进程每调用方固定窗口限流与审批人/callerToken 轮换重叠 env；任务 17 用本地链 `evm_increaseTime`/`evm_mine` 验证 resume/unfreeze 冷却结束成功路径（审计/callerId/nonce/链上状态）；任务 18 评估 node:sqlite experimental 依赖（保留为隔离的 fail-closed 同机参考适配器，跨主机推荐 Redis/DB）。任务 9~17 残余：真实 Redis 服务/集群集成与持久化/故障切换演练未验证；真实 HTTP/mTLS 网关未实现（仅 provider 注入接口）；限流仅单进程（无分布式限流）；审批人/callerToken 轮换为 env 清单运维、未接 HSM/KMS 自动轮换；审批人密钥托管/审批 UI 未部署；真实测试网时间/gas/多节点确认未验证。任务 11 已将 CI 固定工具链配置写入 `.github/workflows/ci.yml`（Foundry v1.11.0、solc 0.8.24、Node 22.x/24.x、Rust 1.101.0、`security/**` 触发、全量 `npm test`）并加根 pin 测试防回退；**未实际触发 GitHub Actions**。

### Q3：哪些已通过攻击测试？
- AP2 10 个、x402 15 个、预算账本 11 个 + 任务 2 共享账本 5 个 + 任务 8 Redis 跨主机账本 7 个、P1-1 4 个 + 任务 7 外部 KMS/HSM 适配 8 个、P1-3 11 个（guardrail 4 + chain-eth 4 + Solidity 3）、P1-4 2 个、P1-5 16 个（mcp 14 + chain-eth 2）+ 任务 3 链上审计/配置 9 个、任务 4 PQC 根身份 16 个（chain-eth 5 + Solidity 11）+ 任务 6 MCP 刹车工具 7 个 + 任务 9/10 MCP 刹车认证/二次审批及补充工具 10 个 + 任务 11 CI pin 1 个 + 任务 12 nonce 存储 1 个 + 任务 13 Redis nonce store 4 个 + 任务 14 默认 fail-closed/legacy opt-in 1 个 + 任务 15 transport 鉴权 2 个 + 任务 16 限流/轮换 1 个 + 任务 17 冷却成功路径 1 个 + 任务 19 根绑定/级联 17 个（Solidity 14 + chain-eth 3），合计 156 个新增测试全部通过；原有回归全绿（Node 881/881，Solidity 122/122）。任务 5 Rust `aegis-guard` 23/23（19 policy + 3 instruction + `test_id`）；未做 Solana runtime E2E。
- 攻击覆盖包括：授权 100 改 101/1000、换币种/资产/收款人/链、明细合计篡改、异步窗口篡改、并发双花（同机多进程 SQLite）、重复幂等键、重启/跨日/TTL、空白名单四态、审计重复/修改/删除（中间+尾部）/插入/重排/乱序/多进程并发/写失败/截断/灾难恢复、链上广播前审计 fail-closed、PQC 根记录字段篡改/过期/supersedes/派生地址、根注册表权限/轮换/撤销/时间窗、任务 19 bind 权限/一次性不可更换、绑定后 legacy 注册拒绝、未知/撤销/过期/未生效/地址不匹配根拒绝、根撤销/轮换/过期后执行即时拒绝、级联权限/幂等/分页、MCP 刹车工具错误角色 key/审计不可用/冷却期/链上状态与审计联动。

### Q4：哪些未解决？
- Signer 父进程完全失陷：外部 KMS/HSM 适配器已实现并 mock 测试（无 envelope/password/私钥入进程），但**真实 KMS/HSM 未接入/未部署**；本地 `spawnSigner` 仍传 envelope+password → 本地路径 **NOT ADDRESSED**，R-P1-1 仍打开。
- PQC 根身份：方案 B 的独立 `RootIdentityRegistry` 与链下记录签名/验签已实现（注册/轮换/撤销）；任务 19 已使 `bindRootRegistry` 的 `SmartAccount` 强制根绑定与实时/物化级联（Solidity 14 + chain-eth 本地链 E2E 3），但**未调用 `bindRootRegistry` 的既有部署仍为 legacy/unbound**、**链上不验证 ML-DSA**（受信 `registryKey` 清单）、**不证明公钥确定性派生**、物化 revoked 依赖 permissionless 级联调用（执行路径已实时拒绝）、JS 模拟引擎与 MCP `smart_account_setup` 默认部署路径未接入；链上 PQC 验签仍未实现。
- ~~Solidity P1-3 白名单改动未编译验证；94 个 Solidity 测试未执行~~ → 已解决：122/122 合约测试通过（含 3 个 P1-3 专项 + 11 个根身份注册表 + 14 个任务 19 根绑定/级联）。
- ~~基线 29 个陈旧 artifact 失败未在本机修复~~ → 已解决：重建 artifact 后 Node 881/881 全绿（含任务 11 根 CI pin、任务 12 SQLite nonce、任务 13 Redis nonce、任务 14~17 刹车安全测试与任务 19 根绑定 E2E）。
- Solana Program/PDA 源码（`contracts/solana/aegis-guard`）已实现并通过 23 个 Rust 单元测试，但未做 Solana runtime/validator 端到端验证、未构建 SBF、未部署，对外仍为链下软约束；仍需部署前替换占位 ID、集成测试与评审。
- 同机多进程预算账本已补 SQLite 适配器（`createSqliteSpendLedger`，WAL + `BEGIN IMMEDIATE`，多进程并发/幂等测试通过）；任务 8 已补跨主机 Redis Lua 原子账本适配器（`createRedisSpendLedger`，单 key 状态、任意精度十进制金额、fail-closed，7 测试通过），但**未连接真实 Redis 服务/集群**验证持久化/故障切换/超时监控；单 key 全局状态为参考实现，高数据量需分片与历史归档。
- 审计多实例文件锁依赖共享文件系统；本地 checkpoint 无法防目录级同时删除；链上锚定服务默认关闭，生产需按 preflight 配置 `AUDIT_LOG_FILE` + `AUDIT_REQUIRE_DURABLE=1` + `AUDIT_ANCHOR_*` 并在 `NODE_ENV=production`/`AUDIT_PRODUCTION_STRICT=1` 下启动（否则缺项拒绝启动）；锚定密钥托管与监控仍需部署落地。~~`mcp-server` 无 revoke/freeze MCP 工具入口~~ → 任务 6 已新增 `smart_account_revoke_session`/`smart_account_freeze`/`smart_account_unfreeze`（角色签名校验 + 广播前审计 fail-closed）；任务 9 已新增调用方 `callerToken` 认证 + 独立审批人单次 EIP-191 签名二次审批（参数绑定/TTL/防重放/生产严格 preflight）；任务 10 已补齐 `pause`/`resume`/`emergency_reduce_limit` MCP 工具（`mcp-brake-approval.test.js` 共 10 通过）；残余：真实 Redis 集群集成未验证、callerToken 应改用 transport/mTLS 鉴权、审批限流/审批人密钥托管/审批 UI/轮换未部署、resume 冷却结束成功路径需时间推进测试；local legacy 单控已在任务 14 改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in（默认强制认证+审批）。
- 任务 11 CI 配置已固定工具链并加入防回退测试，但**未实际触发 GitHub Actions**；首次真实 CI 运行需确认 runner 工具链拉取（Foundry v1.11.0 / Rust 1.101.0）、Linux 下 Solana crate 编译与 Node 22.x 全量回归。任务 12 的 SQLite 共享 nonce 存储覆盖同机/共享卷多实例与重启；任务 13 已实现跨主机 Redis Lua nonce 适配器（`MCP_BRAKE_NONCE_STORE_REDIS_URL`），但仅用本地 Lua VM + 内存 Redis 模拟器测试脚本语义并验证连接不可达 fail-closed，**未连接真实 Redis 服务/集群**做持久化（AOF/RDB）、主从切换、超时与监控演练。
- P2 文档治理本轮已完成主体：统一五级状态口径（`SECURITY_INVARIANTS.md` 增加旧三级→五级映射）；更新 `README.md`/`STATUS.md` 的模块状态、源码/测试映射与残余风险链接；`SECURITY_AUDIT.md` 标记为旧 NexusGenesis L1 历史归档；`SECURITY.md` 增加历史归档范围提示并移除/标注旧 L1 `✅ Production`、旧赏金与审计时间表等过时承诺；`SECURITY_GAP_ANALYSIS.md` 记录 GAP-001/003/004 未闭环项与 P1-5 补充。仍有可选后续项：将 `SECURITY_INVARIANTS.md` 正文旧三级标签逐条替换为五级标签。

### Q5：距离受控测试网 / 封闭试运行 / 生产分别缺什么？
- **受控测试网（Controlled Testnet）**：CI 已配置固定 Foundry v1.11.0 / solc 0.8.24 / Node 22.x/24.x / Rust 1.101.0 重建 artifact 并跑 Solidity + Node 全量（需在真实 GitHub Actions 首次验证）；部署并验证白名单新合约；配置 `AUDIT_LOG_FILE` + `AUDIT_REQUIRE_DURABLE=1` + 外部锚定 `AuditAnchor.sol`；完成外部独立安全评审与密钥托管方案（KMS/HSM）。当前可先做“仅测试资产、同机 SQLite 共享账本、Node+Solidity 测试证据”的受控测试，但仍需明示上述未解决风险。
- **封闭试运行（Closed Beta）**：同机多进程可用 SQLite 共享账本；跨主机需 Redis/DB 原子事务适配器；多实例审计集中写入/收集器与游标告警；所有链上特权操作接入审计；Solana Program 已实现源码与单元测试，仍需 SBF 构建 + runtime/validator 集成测试 + 部署后才能切换 `CHAIN_SECURITY_MODEL`（在此之前 Solana 仅限低风险）；五级状态文档统一；生产级配置/密钥隔离与监控告警演练；灾难恢复与密钥轮换演练。
- **生产（Production）**：完成 `SECURITY-REVIEWED` 外部审计并关闭所有阻断项；PQC 根身份可使链下服务强制校验已验证记录（方案 B 注册表与任务 19 `SmartAccount` 强制绑定/级联已实现并通过本地测试，仍需旧部署迁移、MCP/JS 默认路径接线、真实测试网验证，以及明确接受链上不验 ML-DSA/secp256k1 根风险或另行立项链上 ML-DSA 验签）；KMS/HSM 托管与父进程失陷威胁处置；链上锚定与审计密钥分离托管；覆盖率/模糊测试/形式化关键路径；发布 preflight、回滚与事件响应 runbook；持续监控与独立对账。

## 6. 当前状态判定

| 维度 | 状态 |
|---|---|
| P0-1 / P0-2 / P0-3 | IMPLEMENTED + TESTED（Node 本地；P0-3 含 SQLite 多进程共享账本 + 任务 8 Redis Lua 跨主机账本适配器 mock 测试，未接真实 Redis） |
| P1-1 | 本地路径 IMPLEMENTED + TESTED（父进程失陷 NOT ADDRESSED）；任务 7 外部 KMS/HSM 适配器 IMPLEMENTED + TESTED（mock，未接真实 KMS/HSM，R-P1-1 仍打开） |
| P1-2 | IMPLEMENTED + TESTED（本地；方案 B：链下 PQC 记录签名/验签 + 独立链上注册表 + 任务 19 `SmartAccount` 强制根绑定/运行时与物化级联；未绑定旧部署仍 legacy、链上不验 ML-DSA、受信 `registryKey`、非派生证明、MCP/JS 默认路径未接线） |
| P1-3 | JS + Solidity: IMPLEMENTED + TESTED（108 个合约测试全绿，含 3 个 P1-3 专项） |
| P1-4 | IMPLEMENTED + TESTED（Solana Program/PDA 源码 + 23 Rust 单元测试；未部署/未 runtime E2E，模型仍 `off-chain-soft`） |
| P1-5 | IMPLEMENTED + TESTED（生产配置/集中存储/锚定默认关闭等残余风险见报告；任务 9/10 刹车认证+二次审批+pause/resume/reduce 工具、任务 12/13 SQLite/Redis nonce 适配器、任务 14 默认强制+legacy opt-in、任务 15 transport 鉴权接口、任务 16 单进程限流与密钥轮换重叠、任务 17 冷却成功集成测试均本地通过；真实 Redis 集群、真实 HTTP/mTLS 网关、分布式限流、HSM-KMS 自动轮换/审批 UI 待部署） |
| 总体 | **非 `SECURITY-REVIEWED`，非 `PRODUCTION-READY`** |

## 7. 建议后续顺序

1. ~~CI 固定 Foundry/solc 重建 artifact 并执行全量回归~~ → 已完成本地验证（Node 881/881，Solidity 122/122，Rust 23/23）并将固定版本写入 `.github/workflows/ci.yml`（Foundry v1.11.0、solc 0.8.24、Node 22.x/24.x、Rust 1.101.0、`security/**`、全量 `npm test`）+ 根 pin 测试；**未实际触发 GitHub Actions**，首次真实 CI 运行待确认。
2. 按 `SECURITY_RESIDUAL_RISKS.md` 处理剩余阻断项：真实 KMS/HSM/PKCS#11 接入（任务 7 已完成适配器 + HTTP provider + mock 测试，仍需生产 provider/IAM/密钥策略/TLS-mTLS/审批限流/监控）、真实 Redis 集成验证（任务 8 跨主机账本与任务 13 MCP Redis nonce 已完成适配器 + Lua VM/模拟器测试，仍需真实 Redis 持久化/故障切换/监控演练）、MCP transport 鉴权/调用方限流/审批人密钥托管与轮换（任务 9/10/12/13/15/16 已完成协议 + SQLite/Redis nonce 适配器 + 可插拔 transport provider 接口 + 单进程限流/轮换重叠与本地测试；真实 HTTP/mTLS 网关、分布式限流与 HSM/KMS 自动轮换仍待完成）、审计锚定部署/密钥托管与监控；`ChainConnection` 审计接线、生产审计 preflight 与方案 B 链下 PQC 根记录/独立注册表已完成。
3. ~~Solana 链上 Program/PDA 硬约束~~ → 任务 5 已实现 `contracts/solana/aegis-guard` 源码与 23 个 Rust 单元测试；仍需 SBF 构建、`solana-program-test`/validator 端到端测试、部署与评审；`SmartAccount` 强制根记录绑定或链上 ML-DSA 验签（需协议变更确认）；受信 `registryKey` 去信任化；真实 KMS/HSM 与真实 Redis 部署集成验证。
3. P2 文档治理主体已完成（见第 5 节 Q4）；剩余可选后续：把 `SECURITY_INVARIANTS.md` 正文旧三级标签逐条改写为五级标签，并在发布流程中持续校验文档状态口径。
4. 在进入测试网前完成独立安全评审与密钥/审计运维演练；任何阶段不得把本轮 `TESTED` 表述为 `PRODUCTION-READY`。
