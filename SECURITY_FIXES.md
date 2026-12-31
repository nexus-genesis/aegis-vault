# SECURITY_FIXES — 安全整改修复清单（第一至四轮 + 任务 2~12 补充）

> 日期：2026-12-30
> 分支：`security/p0-remediation`（任务 3~11 已推送至 `origin/security/p0-remediation`；任务 12~19 为本地提交）
> 范围：`aegis-vault`（`NexusGenesis` 未修改）
> 约束：只做安全修复、不扩展功能；修改前先复现/先失败；未删除或篡改原有失败测试；未执行真实链上支付/部署/生产配置变更；未提交 `main`。

## 0. 提交记录

| 提交 | 内容 |
|---|---|
| `ced454d` | 记录整改前基线（`SECURITY_BASELINE.md`） |
| `98f2e43` | 第一轮 P0-1 / P0-2：AP2 mandate 与 x402 settlement 绑定授权快照 |
| `a07db38` | 第二轮 P0-3：x402 预算预占账本状态机、幂等、持久化、过期回收 |
| `8167cac` | 第三轮 P1-1 ~ P1-4：Signer 威胁模型纠偏、PQC 评估、白名单 fail-closed、链安全等级元数据 |
| `49462ee` | 第四轮 P1-5：审计事件标识/顺序/重复防护/写失败 fail-closed/多实例锁/checkpoint 与锚定截断检测 |
| `d2eddd5` / `c3b60f0` | 第五轮：全量回归、六份报告与文档治理（P2） |
| `decc93c` | 任务 1：pinned solc 0.8.24 编译、Foundry v1.11.0 验证 P1-3 Solidity 白名单（97/97）并重建 artifact 清除 29 个基线失败 |
| `e59ad83` | 任务 2：SQLite 多实例共享预算账本 `createSqliteSpendLedger`（同机多进程 WAL + `BEGIN IMMEDIATE`） |
| `ec709cf` | 任务 3：`ChainConnection` 特权操作广播前审计（fail-closed）+ 生产审计配置 preflight |
| `c0c03fe` | 任务 4：PQC 根身份方案 B（链下 ML-DSA 记录 + 独立 `RootIdentityRegistry`） |
| `51d5a51` | 任务 5：Solana `aegis-guard` Program/PDA 源码 + 23 个 Rust 单元测试（未部署/未 runtime E2E） |

## 1. 修复总表

| 项 | 问题 | 状态（五级口径） | 主要修改文件 | 主要测试 |
|---|---|---|---|---|
| P0-1 | AP2 Mandate 金额/币种/资产/收款人/链未绑定授权快照 | **TESTED**（Node 攻击测试通过；未做外部安全评审） | `packages/guardrail-ap2/src/index.js` | `guardrail-ap2/test/security-attack.test.js`（10）+ 既有 13 |
| P0-2 | x402 授权快照与实际结算请求未绑定；签名窗口篡改；重放 | **TESTED** | `packages/guardrail-x402/src/index.js` | `guardrail-x402/test/security-attack.test.js`（15） |
| P0-3 | 日预算 check-then-act 并发、无状态机/幂等、重启丢失、多实例共享 | **TESTED**（含 SQLite 多进程共享账本 + 任务 8 Redis Lua 跨主机账本适配器 mock 测试；未接真实 Redis） | `packages/guardrail-x402/src/index.js`、`src/redis-ledger.js` | `guardrail-x402/test/security-budget.test.js`（11）、`security-shared-ledger.test.js`（5）、`redis-ledger.test.js`（7） |
| P1-1 | Signer Worker 威胁模型过度声明、错误回显/孤儿进程；父进程持有 envelope+password；无 KMS/HSM | **TESTED（本地）**；任务 7 新增外部 KMS/HSM 签名适配器 + HTTP provider（无 envelope/password/私钥入进程，mock 远程 signer 验证）；父进程完全失陷对本地 `spawnSigner` 仍 **NOT ADDRESSED**；真实 KMS/HSM 未接入 | `packages/agent-keys/src/signer.js` / `signer-worker.js` / `external-signer.js` / `index.js` | `agent-keys/test/security-signer-trust.test.js`（4）、`security-external-signer.test.js`（8） |
| P1-2 | PQC 根身份与链上地址绑定不足 | **TESTED（本地）**（方案 B：链下 PQC 签名记录 + 独立链上注册表；任务 19 `SmartAccount` 支持强制根绑定与根撤销/轮换/过期级联，`bindRootRegistry` 后 legacy 注册禁用；链上仍不验 ML-DSA，未绑定 registry 的旧部署仍为 legacy） | `contracts/solidity/src/SmartAccount.sol`、`RootIdentityRegistry.sol`、`packages/chain-eth/src/root-identity.js`、`chain-connection.js`、`docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md` | `RootIdentityRegistry.t.sol`（11）、`RootBoundSmartAccount.t.sol`（14）、`security-root-identity.test.js`（5）、`security-root-binding.test.js`（3） |
| P1-3 | 空白名单/缺失白名单语义 fail-open | **JS + Solidity: TESTED** | `guardrail-x402/src/index.js`、`chain-eth/src/smart-account.js`、`contracts/solidity/src/SmartAccount.sol` | `guardrail-x402/test/security-scoping.test.js`（4）、`chain-eth/test/security-whitelist.test.js`（4）、`contracts/solidity/test/WhitelistFailClosed.t.sol`（3） |
| P1-4 | EVM/Solana 安全等级不对称且无机器可读声明 | **TESTED**（Solana 仍为链下软约束；任务 5 新增 Program/PDA 源码与 Rust 单元测试，未部署/未 runtime E2E，标签保持 `off-chain-soft`） | `chain-eth/src/smart-account.js` / `index.js`、`chain-sol/src/sol.js` / `index.js`、`contracts/solana/aegis-guard/src/{state,policy,lib}.rs`、`docs/security/CHAIN-ENFORCEMENT-MATRIX.md` | `chain-sol/test/security-model.test.js`（1）、`chain-eth/test/security-whitelist.test.js`（1）、Rust `cargo test`（23） |
| P1-5 | 审计缺事件 ID/关联字段/重复与顺序防护；写失败静默；多实例断链；尾部截断检测缺口；撤销冻结无审计；生产审计配置未闭环；MCP 缺 revoke/freeze 工具入口；特权刹车工具无调用方认证/二次审批；缺 pause/resume/emergencyReduceLimit 工具；审批 nonce 仅进程内存 | **TESTED**（外部锚定默认关闭；任务 6 新增 revoke/freeze/unfreeze MCP 工具，链上广播前审计 fail-closed；任务 9 新增调用方 token 认证 + 独立审批人单次签名二次审批，生产 preflight 强制配置；任务 10 新增 pause/resume/emergency_reduce_limit 工具并接入同一认证/审批/审计包装；任务 12 新增审批 nonce SQLite 同机持久化/共享存储；任务 13 新增跨主机 Redis Lua（ZSET）原子 nonce 存储并纳入生产 preflight，二者恰好配置其一；任务 14 将 local legacy 单控改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in，默认所有 profile 强制认证+审批；任务 15 支持 `MCP_BRAKE_CALLER_AUTH_MODE=transport` 可插拔 transport 鉴权（不再接收工具参数 callerToken）；任务 16 增加每调用方限流与审批人/调用方密钥轮换重叠（旧地址/旧 token）；任务 17 补 pause/resume 与 freeze/unfreeze 冷却结束后成功路径本地链时间推进集成测试；任务 18 完成 `node:sqlite` experimental 依赖评估；见残余风险） | `mcp-server/src/audit-log.js`、`audit-anchor.js`、`brake-approval.js`、`brake-nonce-store.js`、`server.js`、`chain-state-store.js`、`packages/chain-eth/src/smart-account.js`、`chain-connection.js`、`packages/chain-eth/test/helpers/local-chain.mjs` | `mcp-server/test/audit-integrity-p1-5.test.js`（14）、`audit-production-config.test.js`（5）、`mcp-smart-account-brakes.test.js`（7）、`mcp-brake-approval.test.js`（16）、`mcp-brake-nonce-redis.test.js`（4）、`chain-eth/test/security-audit-hook.test.js`（2）、`security-broadcast-audit.test.js`（4） |

## 2. 逐项修改前后

### P0-1 AP2 Mandate 绑定（`98f2e43`）

- **修改前**：`toCheckoutMandate()` 可用 `ctx.total` 覆盖授权金额；`verifyCosignature()` 不比对 Mandate 字段与授权快照；`contents` 不校验合计；金额用松散 `String()`。
- **修改后**：新增整数原子单位解析，拒绝浮点；`checkout.total` 强制来自 `snapshot.amount`；`ctx.total` 不一致直接抛错；`contents` 合计必须等于授权金额；`bind()` 签名前校验；`verifyCosignature()` 验证端二次比对 `payment_details.total/currency/recipient/chain`、`checkout.total/contents`。
- **测试**：10 个攻击用例（100→101/1000、明细合计、重签名后改金额/币种/收款人/资产/链等）均先红后绿；`guardrail-ap2` 23/23 pass。

### P0-2 x402 结算绑定（`98f2e43`）

- **修改前**：`verifySnapshot()` 只验快照自身；`withGuardrail()` 在签名 await 窗口可能把被篡改的 `payment` 交给 `doPayment()`；无统一结算验证入口；mismatch 可能误耗 nonce。
- **修改后**：新增 `compareBindingFields` / `settlementBindingErrors` / 导出 `verifySettlement(snapshot, settlement, opts)`；逐字段比对 `agentId/amount/asset/payTo/chain/purpose/requestId/nonce/expiresAt`；`verifySnapshot(...,{consumeNonce:false})` 通过后才消费 nonce（mismatch 不耗 nonce）；`withGuardrail()` 在 `doPayment` 前复核 payment 与快照，篡改则释放预占/拒绝。
- **测试**：15 个攻击用例（金额 100→101/1000、币种/资产/收款人/链/requestId/agentId/purpose/nonce 替换、过期、重复结算、异步窗口篡改）通过；`guardrail-x402` 共 60/60 pass。

### P0-3 x402 预算状态机/账本（`a07db38`）

- **修改前**：日预算读后写存在并发双花窗口；无 `reservation_id`/状态机；重试无幂等；账本仅内存，重启丢失；失败/超时不释放。
- **修改后**：
  - `RESERVATION_STATES = CREATED/RESERVED/PENDING/SETTLED/FAILED/EXPIRED`，新增 `createInMemorySpendLedger` / `createFileSpendLedger`（JSON + 原子 rename；注明多进程需外部适配器）。
  - `reserve/markPending/settle/fail/expireStale/get/list/lookup`；显式 `idempotencyKey` 重复返回 DENY `duplicate` 并带原 `reservationId`，不重复占用/不二次授权；FAILED/EXPIRED 可重试；活跃预占跨日仍占用；TTL 懒回收；日额度 UTC 00:00 重置，可按结算日归桶。
  - `createX402Guardrail` 支持注入时钟 `now`；`withGuardrail` 支付前 PENDING、成功 settle、异常/篡改 fail 释放。
- **测试**：11 个并发/幂等/重启/超时/跨日/withGuardrail 用例通过。

#### 任务 2 补充：多实例共享预算账本适配器（SQLite）

- **修改前**：内存账本仅单进程；文件账本为单写者 JSON 快照，多进程并发写同一文件会互相覆盖/超卖。
- **修改后**：新增导出 `createSqliteSpendLedger(filePath, { ttlMs, now, busyTimeoutMs })`（`node:sqlite`，Node ≥ 22.5；不可用时 fail-closed 抛错）：
  - 表 `spend_reservations` + WAL + `busy_timeout`（先于 WAL/DDL 设置，避免多进程首次打开 `database is locked`）。
  - 每个操作（reserve/markPending/settle/fail/get/list/lookup/pending/spent/release/expireStale）在 `BEGIN IMMEDIATE` 写锁事务内完成读-改-写，跨进程串行化；幂等键、日额度求和、预占插入原子。
  - 接口与内存/文件账本一致，可直接注入 `createX402Guardrail({ spendLedger })`；额外提供 `close()`。
  - 边界：SQLite 适用于**同机/共享文件系统多进程**；跨主机/弱一致网络存储仍需实现同一 async 接口的 Redis/DB 适配器。
- **测试**：`security-shared-ledger.test.js` 5 个用例（状态机/TTL、2 个独立进程并发 5×300 在 maxDaily=1000 下恰好 3 笔成功、跨进程共享幂等键只落 1 笔、跨进程 settle 即时可见、guardrail 注入共享账本并发不超限）；x402 全量 **65/65 pass**。

### P1-1 Signer Worker 诚实威胁模型（`8167cac`）

- **修改前**：源码声称隔离已解决父进程完全失陷；错误响应可能回显密码；init 失败可能遗留 worker 进程。
- **修改后**：`SIGNER_SECURITY_MODEL = { parentCompromiseConfidentiality: 'not-addressed', kmsBacked: false }`；源码注释改为 TRUST BOUNDARY，明确父进程失陷时 spawn 持有 envelope + password 可离线解密，**未解决**；新增 `redactSignerSecrets` 脱敏密码/长 hex；`SignerHandle` stderr 脱敏；init 失败/超时 `SIGKILL` worker 并清理；init 后 best-effort 清空 password。
- **测试**：4 个用例 + 既有回归，`agent-keys` 176/176 pass。

### P1-2 PQC 身份绑定评估（`8167cac`，仅文档）

- 新增 `docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md`：链上只认 secp256k1 `ecrecover`，不能证明 PQC 根派生；缺根身份注册/轮换/全局撤销；比较方案 A 维持现状 / B `RootIdentityRecord`（推荐）/ C 链上 ML-DSA（1.2M–9.7M gas/次，暂不部署）。
- **未修改**协议、密钥格式、派生逻辑。

#### 任务 4 补充：PQC 根身份链上记录（方案 B）

- **修改前**：根身份无链上注册/轮换/全局撤销记录；链下无标准化的 `RootIdentityRecord` 签名格式与验签入口。
- **修改后**（新增独立文件，**不修改 `SmartAccount` ABI/存储/验签**，不改既有 `registerSession` 语义）：
  - `contracts/solidity/src/RootIdentityRegistry.sol`：`registryKey`（部署者）唯一可写；`registerRootIdentity(rootId, recordHash, ethAddress, solAddress, derivationVersion, issuedAt, expiresAt)`；`rotateRootIdentity(oldRootId, newRootId, ...)` 原子把旧记录 `supersededBy=new`、新记录 `supersedes=old`；`revokeRootIdentity(rootId)`；`isRootActive(rootId)` 检查存在、未撤销、未轮换、`block.timestamp ∈ [issuedAt, expiresAt]`；`getRoot`；事件 `RootRegistered/RootRotated/RootRevoked`；错误 `NotRegistryKey/InvalidRootRecord/RootAlreadyExists/RootNotFound/RootNotActive`。链上只存 `recordHash` 承诺，**不验证 ML-DSA 签名**（受信 `registryKey` 管理 + 链下验签）。
  - `packages/chain-eth/src/root-identity.js`：`rootId = keccak256("aegis-root-identity|scheme|schemeVersion|" || pqcPublicKey)`；`recordHash = keccak256(键排序的规范化记录载荷)`；`createRootIdentityRecord()` 用 `deriveEthWalletFromPQC` 派生 ETH 地址并用 ML-DSA `signSync` 签名；`verifyRootIdentityRecord()` 异步验签 + scheme/`derivationVersion` fail-closed + rootId 一致性 + 时间窗（可 `checkTime:false`）；`verifyRootIdentityForAddress()` 额外比对会话 `agentEvmAddress`；`rootIdentityToRegistryArgs()` 输出链上调用参数（`solAddress` 缺省 `bytes32(0)`）。通过 `packages/chain-eth/src/index.js` 命名导出、`package.json` 增加 `./root-identity` 子路径导出。
  - **诚实边界**：现有 ETH 派生以 PQC 私钥哈希为种子，公钥无法反推地址，记录是“PQC 根私钥持有者签名的地址声明”，不是公钥确定性派生证明；链上 registry 是受信管理员清单；`SmartAccount` 不自动强制 session 地址等于记录地址；`revokeRootIdentity` 不替代 `revokeSession`；Solana 仍无链上 Program/PDA 约束。
- **测试**：`contracts/solidity/test/RootIdentityRegistry.t.sol` 11 个（权限/参数校验/注册读取/重复/轮换/撤销/时间窗）；`packages/chain-eth/test/security-root-identity.test.js` 5 个（生成验证、字段篡改检测、过期/未生效、supersedes 纳入签名、registry 参数确定性）；Solidity 全量 **108/108 pass**，chain-eth **108/108 pass**，root Node **835/835 pass**。

#### 任务 5 补充：Solana Program/PDA 链上硬约束（源码 + 单元测试；未部署/未 runtime 验证）

- **修改前**：Solana 只有 ed25519 派生/签验，额度、白名单、过期、nonce 均为链下软约束；无 Program/PDA。
- **修改后**（新增 `contracts/solana/aegis-guard`，Rust，`solana-program = 2.2.1`，`borsh = 1.5`，提交 `Cargo.lock`）：
  - `src/state.rs`：`SessionState`（512B：owner/agent/vault/mint、`max_per_tx`、`max_daily`、`spent_today`、`day_index`、`issued_at`/`expires_at`、`last_nonce`、`revoked`/`frozen`、`allow_any_recipient`、最多 8 个白名单）；`GuardInstruction`（InitializeSession/ExecuteTransfer/RevokeSession/FreezeSession/ResumeSession/OwnerWithdraw）；稳定错误码 6000..6016。
  - `src/policy.rs`：纯逻辑状态机——`initialize_session`（零地址/零限额/过期时间/白名单超限/零 session_id 拒绝）、`execute_transfer`（agent 签名、未撤销/未冻结、时间窗、非零金额、per-tx、UTC 日桶 `spent_today` 重置、`max_daily` 防溢出、`nonce > last_nonce`、白名单 fail-closed/显式 `allow_any_recipient`）、owner 撤销/冻结/解冻/提取（agent 调管理指令返回 `UnauthorizedOwner`）。
  - `src/lib.rs`：`entrypoint!` 处理器；PDA `["session", session_id]`（状态账户）与 `["vault", session_id]`（SPL Token 账户，authority=session PDA）；`InitializeSession` 用 `system_instruction::create_account` + `invoke_signed` 创建 PDA 并初始化 vault token account；`ExecuteTransfer` 校验 token account（mint/owner/session PDA）、调用策略、`invoke_signed` 执行 SPL Token `Transfer`（tag 3）；`OwnerWithdraw` 仅允许 owner 提取到自己的 token account；占位 Program ID 部署前替换。
  - **诚实边界**：仅 Rust 纯逻辑单元测试通过 + Program 编译通过；**未**用 `cargo-build-sbf` 构建 `.so`，**未**运行 `solana-program-test`/validator 端到端 CPI 测试，**未**部署；`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`（新增 `programSource`/`programDeployed:false` 字段），P1-4 仍保持打开。
- **测试**：`contracts/solana/aegis-guard` `cargo test` **23/23 pass**（19 policy + 3 instruction + `test_id`；使用 MSYS2 MinGW gcc + Rust GNU 工具链本地执行，工具链未提交）；Node/Solidity 回归不变（Node 835/835、Solidity 108/108）。

#### 任务 6 补充：MCP 刹车工具入口（revoke / freeze / unfreeze；闭合 P1-5 工具缺口）

- **修改前**：`mcp-server` 虽已有 `ChainConnection` 广播前审计与 `smart_account_setup/execute/preview`，但未暴露 revoke/freeze 工具；运维只能通过 SDK/脚本直接调用连接，MCP 操作面不完整且无法统一审计。
- **修改后**（`mcp-server/src/server.js`、`mcp-server/src/chain-state-store.js`）：
  - 抽出 `selectSmartAccountEntry({ accountId })`（不要求本地缓存存在目标 session），供账户级刹车工具使用。
  - 新增 `resolvePrivilegedSigner(env, entry, role, keyParam)`：非 local profile 拒绝工具参数传私钥（T3.3 key isolation），只使用 `CHAIN_OWNER_PK` / `CHAIN_EMERGENCY_PK`；local profile 可传私钥（缺省用 env 默认 key）；无论 profile，签名地址必须等于该账户登记的 owner/emergency 地址，否则 `SIGNER_ROLE_MISMATCH` fail-closed 拒绝广播。
  - 新增工具与处理器：
    - `smart_account_revoke_session`：`sessionId`（32 字节 hex 必填）、`actor: 'owner'|'emergency'`（默认 owner，合约两者均允许）；调 `entry.conn.revokeSession`；成功后缓存 session `revoked/revokedAt/revokedBy/revokeTxHash` 并更新状态存储。
    - `smart_account_freeze`：仅 emergency 签名；调 `entry.conn.freeze`；成功后读回链上 `frozen()`。
    - `smart_account_unfreeze`：仅 owner 签名；调 `entry.conn.unfreeze`；若冷却期未到返回链上 `CooldownActive`。
  - 三个工具在广播前调用 `assertAuditWritable()`（fail-closed，返回 `AUDIT_WRITE_FAILED`/`AUDIT_FILE_REQUIRED`），广播前审计仍由注入了 `recordAudit` 的 `ChainConnection` fail-closed 执行；完成/失败均记录带 `txHash`/`eventType`/`authorizationId` 的审计事件。
  - `serializeEntry` 持久化 session 的 `revoked/revokedAt/revokedBy/revokeTxHash` 字段（缺省 false/null，兼容旧状态）。
  - **信任边界**：MCP server 仍是受信运维通道（能调用工具的客户端即可触发服务端持有的 owner/emergency 签名）；未新增独立调用方认证/二次审批，属于后续生产化改进项。
- **测试**：新增 `mcp-server/test/mcp-smart-account-brakes.test.js` **7 个用例**：工具注册；错误角色 key 广播前拒绝（链上未 frozen）；emergency freeze 成功 + 链上 `frozen=true` + 审计完成事件 + owner 立即 unfreeze 返回 `CooldownActive` + 错角色 owner key 拒绝；owner revoke 链上 `sessions[sessionId].revoked=true` + 完成审计；emergency revoke 成功；审计不可用（`AUDIT_REQUIRE_DURABLE=1` 无 `AUDIT_LOG_FILE`）时广播前拒绝且未 frozen；`serializeEntry` 持久化 revoked 元数据。`mcp-server` 全量 **289/289 pass**，根 Node 全量 **842/842 pass**（任务 6 后实测）。

#### 任务 7 补充：外部 KMS/HSM 签名适配器与去父进程口令路径（P1-1，部分缓解）

- **修改前**：仅本地 `spawnSigner` 路径，父进程在初始化 IPC 中发送密文 `envelope` + 明文 `password`；无任何 KMS/HSM 适配接口，父进程完全失陷可离线解密。
- **修改后**（`packages/agent-keys/src/external-signer.js`、`src/index.js`、`package.json` 新增 `./external-signer` 导出）：
  - `createExternalSigner({ provider, keyId, publicKey, address?, policy?, timeoutMs? })` 返回 `ExternalSignerHandle`：**不接收 envelope/password，不持有私钥**；只把精确 UTF-8 `message` 发给外部 provider 做 ML-DSA-44 签名，并在本地用公钥验签（长度/无效签名/错密钥均 fail-closed）。
  - `createHttpProvider({ url, token, keyId, headers?, timeoutMs?, fetchImpl? })`：定义远程 KMS/HSM 网关 HTTP 协议（POST JSON `operation/keyId/scheme/message` → `{signature}`），强制 `https://`（仅 localhost/127.0.0.1 允许 http 供本地测试），Bearer token、超时、HTTP 错误处理，错误信息不回显 token。
  - 通道守卫与本地 worker 对齐：`signMessage` 拒绝 hash-shaped 与 `agent_asset_intent` JSON；`signIntent` 金额取自被签 payload；`sign()`/`signIntent()` 可选客户端策略（`checkSpendAllowedTiered`）用于纵深防御（文档明示：父进程失陷可绕过客户端策略，真实授权依赖 provider 侧 IAM/密钥策略与链上校验）。
  - `EXTERNAL_SIGNER_SECURITY_MODEL` 机器可读声明：`keyMaterialInProcess:false`、`requiresEnvelopeOrPassword:false`、`parentCompromiseConfidentiality:'depends-on-provider-auth-and-key-policy'`、`localWorkerParentCompromise:'not-addressed'`。
  - **诚实边界**：仅用本地 mock remote signer 验证适配器与协议，**未接入真实云 KMS/HSM/PKCS#11 设备，未做生产 IAM/密钥策略/TLS-mTLS/监控/凭据轮换**；父进程若持有有效 provider 凭据仍可在 provider 策略范围内请求签名；本地 `spawnSigner` 仍在且对父进程完全失陷 **NOT ADDRESSED**；R-P1-1 仍打开。
- **测试**：`packages/agent-keys/test/security-external-signer.test.js` **8/8 pass**（模型声明；无 envelope/password/privateKey 的 handle/签名与请求体检查；signMessage 拒绝 hash-shaped/asset-intent 且不调用 provider；signIntent 金额绑定与策略超限/缺金额；sign() 策略；错密钥签名拒绝；HTTP TLS 边界/401 不泄露 token/超时；close 后拒绝）。`packages/agent-keys` 全量 **184/184 pass**；根 Node 全量 **850/850 pass**（任务 7 后实测）。

#### 任务 8 补充：跨主机共享预算账本适配器（Redis Lua 原子脚本，P0-3 / R-P0-3）

- **修改前**：仅 SQLite 共享账本（依赖共享文件系统，跨主机不可用）；跨主机多实例若各用内存/文件账本可同时通过同一日额度（双花）；无 Redis 适配器。
- **修改后**（新增 `packages/guardrail-x402/src/redis-ledger.js`，由 `src/index.js` 导出 `createRedisSpendLedger` 并加入 default 导出）：
  - `createRedisSpendLedger(client, { key='aegis:x402:spend:state', ttlMs=300000, now=Date.now, quitOnClose=false })`，完整实现既有 async 账本契约：`pending/spent/reserve/markPending/settle/fail/expireStale/get/lookup/list/release/close`。
  - 全部状态（records/idem/spent）存于单个 Redis key 的 JSON 文档；每个操作一次 `EVAL` 执行服务端 Lua 脚本，在 Redis 单线程临界区内原子完成「加载状态 → 过期清理 → 幂等检查 → 日额度比较 → 写入/状态流转」，跨主机并发 `reserve()` 不会同时通过日额度。
  - 金额在 Lua 内用十进制字符串任意精度比较/加法（`decCmp`/`decAdd`），不经 Number，支持超过 `Number.MAX_SAFE_INTEGER` 的原子单位；`spent` 按结算 UTC 日累计；TTL 懒清理、状态机/幂等/部分结算/超预占拒绝与 SQLite/内存实现语义一致。
  - 客户端契约：`client.eval(script, numKeys, ...keysAndArgs)`（ioredis 风格，文档给出 node-redis v4 包装示例）；无新增运行时依赖；客户端缺失/异常/返回非字符串/非法 JSON 一律 **fail-closed** 抛错，不静默降级到内存账本。
  - **诚实边界**：新增 devDependency `fengari` 仅用于测试时在真实 Lua VM 中执行脚本，配合内存 Redis 命令模拟器验证（GET/SET）；**未连接真实 Redis 服务/集群/哨兵**，未验证 AOF/RDB 持久化、主从切换、网络超时重试与监控；单 key 全局状态为原子性优先的参考实现，高数据量需按租户分片；state JSON 历史记录不自动清理。R-P0-3 现实部署集成验证前仍打开。
- **测试**：新增 `packages/guardrail-x402/test/redis-ledger.test.js` **7/7 pass**（状态机/幂等/部分结算/TTL 与参考实现一致；两客户端并发 10×300 max=1000 恰好 3 笔成功、pending=900；并发同幂等键只落 1 笔且 settle 后仍去重；超过 MAX_SAFE_INTEGER 金额任意精度与跨日额度重置；非法转换/ID 碰撞/超预占/release 兼容；guardrail 注入两 Redis 账本实例并发评估仅 1 个 ALLOW；Redis 异常/非法 JSON/非字符串/输入非法/关闭后 fail-closed）。`guardrail-x402` 全量 **72/72 pass**；根 Node 全量 **857/857 pass**（任务 8 后实测）。

#### 任务 9 补充：MCP 特权刹车工具调用方认证 + 二次审批（P1-5 / R-P1-5-REVOKE）

- **修改前**：任何能调用 MCP `smart_account_revoke_session` / `smart_account_freeze` / `smart_account_unfreeze` 的客户端都能驱动服务端持有的 owner/emergency 私钥广播链上刹车交易；没有调用方认证，也没有独立第二人审批/参数绑定/防重放。
- **修改后**（新增 `mcp-server/src/brake-approval.js`，接入 `mcp-server/src/server.js`）：
  - **调用方认证**：`verifyBrakeCallerToken(args.callerToken, env)` 对 `MCP_BRAKE_CALLER_TOKEN` 做 sha256 摘要 `timingSafeEqual` 常量时间比较（最小长度 16；错误信息不回显 token）；本地审批记录 `callerId`（`MCP_BRAKE_CALLER_ID`）。
  - **独立二次审批**：审批人地址 `MCP_BRAKE_APPROVER_ADDRESS`（运行时校验必须不同于该账户 `owner`/`emergencyKey`，否则 `APPROVER_IS_OPERATION_KEY`）对固定绑定消息做 EIP-191 personal_sign 签名。消息 `buildBrakeApprovalMessage` 逐行绑定：`aegis-brake-approval-v1`、`action`（revoke_session/freeze/unfreeze）、`accountId`、`contractAddress`、`actor`（owner/emergency）、`sessionId`（规范化 0x 小写）、一次性 `nonce`、`expiresAt`。`verifyBrakeApproval` 校验签名者、参数绑定、过期（`APPROVAL_EXPIRED`）与 TTL 上限（`MCP_BRAKE_APPROVAL_TTL_MS`，默认 5 分钟、上限 1 小时，超限 `APPROVAL_TTL_TOO_LONG`）；`consumeBrakeApproval` 在验证后、任何广播 await 之前同步消费 nonce（重放 `APPROVAL_REPLAYED`）。
  - **强制策略**：`isBrakeProtectionRequired(env, profile)` 在非 local profile、任一保护 env 已配置、`MCP_BRAKE_REQUIRE_APPROVAL=1`、`NODE_ENV=production` 或 `AUDIT_PRODUCTION_STRICT=1` 时强制认证+审批；仅 `CHAIN_PROFILE=local` 且未配置任何保护 env 且非生产时保留 legacy 单控路径（开发兼容，既有任务 6 本地测试不变）。
  - **生产启动 preflight**：`assertBrakeProtectionReady()` 在 `NODE_ENV=production` / `AUDIT_PRODUCTION_STRICT=1` 下与审计 preflight 一起执行；缺/非法 `MCP_BRAKE_APPROVER_ADDRESS`、缺/过短 `MCP_BRAKE_CALLER_TOKEN`、非法 TTL 时抛 `BRAKE_PROTECTION_CONFIG_INVALID` 拒绝启动。
  - **审计/响应关联**：触发保护时，刹车完成/失败审计与响应增加 `callerId` / `approvalNonce`（不记录 token/审批签名原文），维持原有 `txId` / `authorizationId` / `eventType`。
  - **工具 schema**：三个工具增加 `callerToken` 与 `approval { nonce, expiresAt, signature }` 参数描述。
  - **诚实边界**：已消费 nonce 存于当前 MCP server 进程内存，仅单进程防重放；多实例/重启后的跨进程重放防护需集中式 nonce 存储（Redis/DB），本轮未实现；callerToken 经工具参数传递（stdio 无 transport header），HTTP/网关部署应改用 mTLS/transport 鉴权并避免长期 token 进入 LLM 上下文；审批人密钥托管/独立审批 UI/轮换属部署工作，未接真实审批系统；`pause`/`resume`/`emergencyReduceLimit` 仍无 MCP 工具入口。
- **测试**：新增 `mcp-server/test/mcp-brake-approval.test.js` **8/8 pass**（preflight 配置枚举/强制策略/callerToken 不泄露；审批参数绑定/过期/TTL/错审批人/审批人等于操作密钥/重放；freeze 缺/错 token/审批广播前拒绝；合法 freeze 成功 + 审计 callerId/approvalNonce + 重放拒绝且仅 1 次成功审计；revoke 审批绑定 sessionId/actor 错配拒绝 + 合法成功；生产严格启动缺刹车配置拒绝）。`mcp-server` 全量 **297/297 pass**；根 Node 全量 **865/865 pass**（任务 9 后实测）。

#### 任务 10 补充：补齐 `pause` / `resume` / `emergencyReduceLimit` MCP 特权刹车工具（P1-5 / R-P1-5-REVOKE）

- **修改前**：`ChainConnection` 与合约已有 `pause` / `resume` / `emergencyReduceLimit`，但 MCP 仅有 revoke_session / freeze / unfreeze 三个工具入口；运维无法通过 MCP 走统一认证+二次审批+审计路径触发这些既有刹车能力。
- **修改后**（`mcp-server/src/server.js`、`mcp-server/src/brake-approval.js`）：
  - 新增三个 MCP 工具与处理器：`smart_account_pause`（actor=emergency，`account.pause` 审计，读回 `paused`）、`smart_account_resume`（actor=owner，`account.resume` 审计，合约冷却期 `CooldownActive` / `NotPaused` 原样透传）、`smart_account_emergency_reduce_limit`（actor=emergency，`session.limit.reduce` 审计，`authorizationId=sessionId`，更新会话记录 maxPerTx/maxDaily 并持久化）。
  - 三者复用 `authorizeBrakeCall` 的 `callerToken` 认证 + 独立审批人单次签名二次审批 + 广播前 `assertAuditWritable` + `resolvePrivilegedSigner` 角色地址校验 + 完成/失败审计（包含 `callerId`/`approvalNonce`/`txId`）。
  - 审批动作枚举扩展 `pause` / `resume` / `emergency_reduce_limit`。`emergency_reduce_limit` 审批消息新增 `params:` 行绑定规范化 `{"maxPerTx":"...","maxDaily":"..."}`（`normalizeBrakeReduceLimits` / `brakeReduceLimitApprovalParams`）；`sessionId` 绑定目标会话；未绑定/篡改参数、跨动作/跨 actor/跨会话审批一律 `APPROVAL_SIGNER_MISMATCH`。其他动作审批消息格式不变（向后兼容任务 9 审批）。
  - 工具 schema 增加 `pause` / `resume` / `emergency_reduce_limit` 描述与认证参数；`emergency_reduce_limit` 要求 `maxPerTx`/`maxDaily` 均为非负整数原子单位（字符串/安全整数，规范化为十进制字符串；0 = 硬停止），链上仍由合约 reduce-only 强制（提高上限返回 `SelfEscalationRejected`）。
  - **诚实边界**：与任务 9 相同——nonce 仅进程内存单实例防重放；callerToken 经工具参数传递；审批人密钥托管/审批 UI/轮换未部署；本地 local 无保护 env 保留 legacy 单控（任务 14 已改为显式 opt-in）；`resume`/`unpause` 成功路径受 1 小时冷却限制，本地测试验证了鉴权通过后透传 `CooldownActive`（合约层成功路径由既有 Solidity/chain-eth 测试覆盖）。
- **测试**：`mcp-brake-approval.test.js` 新增 2 个用例（总数 **10/10 pass**）：pause/resume 工具注册、缺审批/动作错配/actor 错配广播前拒绝、合法 pause 成功并审计 callerId/approvalNonce、合法 resume 审批通过后透传 CooldownActive 且写失败审计；emergency_reduce_limit 参数规范化/审批绑定校验、篡改参数拒绝、提高上限被合约 `SelfEscalationRejected` 拒绝、合法降低链上生效并审计、重放拒绝。`mcp-server` 全量 **299/299 pass**；根 Node 全量 **867/867 pass**（任务 10 后实测）。

#### 任务 11 补充：CI 固定工具链版本 + 安全分支触发 + 全量回归（环境/发布工程）

- **修改前**（`.github/workflows/ci.yml`）：Foundry 使用浮动 `version: stable`；`push.branches` 不含 `security/**`（安全分支不触发 CI）；Node 矩阵含 18.x/20.x（`node:sqlite` 需 Node ≥22.5，任务 2 共享 SQLite 账本测试在旧 Node 上会失败）；CI 只跑 `npm run test:release-packages`（非全量）；无 Solana Rust `aegis-guard` 测试 job；本地 `foundry`/`solc`/Rust 工具链未写入 CI 复现。
- **修改后**：
  - `.github/workflows/ci.yml`：`push.branches` 增加 `security/**`；Node 矩阵固定 `[22.x, 24.x]`（`fail-fast: false`）；Foundry 两个 job 固定 `v1.11.0` 并执行 `forge --version` 校验；`forge build --use 0.8.24 --force` / `forge test --use 0.8.24` 固定 solc 0.8.24；缓存 key 带 `v1.11.0-solc-0.8.24`；改为运行全量 `npm test`（含所有 workspace 与根目录 CI pin 测试）并保留 deny-list 与 guardrail examples；新增 `solana-guard` job：固定 Rust `1.101.0`、缓存 Cargo、运行 `cargo test --locked --manifest-path contracts/solana/aegis-guard/Cargo.toml`。
  - 根 `package.json` 的 `test` 脚本追加 `node --test test/*.test.js`，使根目录防回退测试纳入全量回归。
  - 新增 `test/ci-toolchain-pins.test.js`：断言安全分支触发、禁止 Foundry/Rust 浮动版本、禁止 Node <22.5、Foundry 双 job 固定 v1.11.0、forge 命令固定 `--use 0.8.24`、本地 `foundry.toml` 固定 solc-0.8.24、全量 `npm test` 替代 release 子集、Solana job 固定 Rust 1.101.0 + `cargo test --locked`、`Cargo.lock`/`package-lock.json` 存在。
  - **诚实边界**：本地已通过 Node 全量、Solidity 108/108（forge v1.11.0 + pinned solc 0.8.24）、Rust 23/23（Rust 1.101.0 GNU）验证并加入防回退测试；**本轮环境无法实际触发 GitHub Actions 运行**，CI runner 上的 foundry-toolchain v1.11.0 / Rust 1.101.0 拉取、Solana crate Linux 编译与 Node 22.x 全套回归仍需在真实 CI 首次运行确认；`solana-guard` 仍仅纯逻辑单测，未做 SBF 构建/runtime E2E/部署。
- **测试**：`test/ci-toolchain-pins.test.js` **1/1 pass**；根 Node 全量 **868/868 pass**（任务 11 后实测）；Solidity **108/108**、Rust **23/23** 保持通过（本地复验基线）。

#### 任务 12 补充：MCP 刹车审批 nonce 持久化/共享防重放存储（P1-5 / R-P1-5-REVOKE）

- **修改前**：任务 9/10 已消费审批 nonce 仅存于当前 MCP server 进程内存 Map，MCP server 重启/同机多实例后可在审批有效期内重放同一审批；生产 preflight 只要求 approver 地址与 callerToken。
- **修改后**（新增 `mcp-server/src/brake-nonce-store.js`，接入 `server.js` 与 `brake-approval.js`）：
  - `consumeBrakeApprovalNonce({ nonce, expiresAt, now, env, memoryStore })`：配置 `MCP_BRAKE_NONCE_STORE_FILE` 时使用 `node:sqlite` 文件数据库（`BEGIN IMMEDIATE` 事务内删除 `expires_at <= now` 过期 nonce + `INSERT OR IGNORE` 唯一 nonce；重复 `changes===0` → `APPROVAL_REPLAYED`；数据库不可用/路径非法/无 `node:sqlite` → `APPROVAL_STORE_UNAVAILABLE` fail-closed，绝不静默退回内存 Map）；未配置该 env 时退回内存 Map（仅本地开发/单实例）。
  - 生产/严格启动 preflight `brakeProtectionConfigErrors` 新增要求 `MCP_BRAKE_NONCE_STORE_FILE` 非空，缺失则 `BRAKE_PROTECTION_CONFIG_INVALID` 拒绝启动；审批人/调用方 token 配置齐全但缺共享 nonce 存储仍拒绝启动。
  - 处理器 `authorizeBrakeCall` 改调 `consumeBrakeApprovalNonce`；成功消费写入 SQLite 文件，同机多实例/重启后仍能拒绝重放。
  - **诚实边界**：SQLite 文件仅覆盖同机/共享卷多实例与重启持久化，**跨主机多实例**仍需共享 Redis/DB（或单实例审批网关），不在弱一致网络文件系统上部署；`node:sqlite` 仍为 Node experimental feature（Node ≥22.5，CI 固定 22.x/24.x）；nonce 清理依赖多实例时钟同步；跨主机集中式 nonce 适配器由任务 13 补齐（Redis Lua，见下节，仍未做真实 Redis 集群验证）。
- **测试**：`mcp-brake-approval.test.js` 新增 1 个用例（总数 **11/11 pass**）：SQLite 持久化消费 + 全新 memoryStore 仍 `APPROVAL_REPLAYED`、表内仅 1 条记录、过期 nonce 清理后可复用、存储路径为目录时 `APPROVAL_STORE_UNAVAILABLE`、处理器在存储不可用时广播前拒绝、空路径 fail-closed；现有 freeze 成功用例额外断言 nonce 已写入 SQLite 表。`mcp-server` 全量 **300/300 pass**；根 Node 全量 **869/869 pass**（任务 12 后实测）。

#### 任务 13 补充：MCP 跨主机 Redis approval nonce store 适配器（P1-5 / R-P1-5-REVOKE）

- **修改前**：任务 12 仅提供 `MCP_BRAKE_NONCE_STORE_FILE`（SQLite 文件，覆盖同机/共享卷）；跨主机多实例部署没有共享 nonce 存储实现，只能在单实例审批网关或弱一致网络文件系统间取舍；`consumeBrakeApprovalNonce`/`authorizeBrakeCall` 为同步函数，无法调用网络 Redis。
- **修改后**（`mcp-server/src/brake-nonce-store.js`、`brake-approval.js`、`server.js`、`mcp-server/package.json`）：
  - 新增 `MCP_BRAKE_NONCE_STORE_REDIS_URL`（`redis://` / `rediss://`）与 `consumeRedisBrakeApprovalNonce(client, nonce, expiresAt, now, { key })`：通过服务端 Lua 脚本在单 key ZSET（默认 `aegis:mcp:brake:nonce`）内原子执行 `ZREMRANGEBYSCORE key '-inf' now` → `ZADD key NX expiresAt nonce`；返回 `OK` 首次消费成功，返回 `REPLAYED` 抛 `APPROVAL_REPLAYED`；同时按最新 member 过期时间 `PEXPIREAT` 设置键 TTL（+60s 缓冲）；客户端异常/非预期响应/缺 `ioredis`/连接失败一律 `APPROVAL_STORE_UNAVAILABLE` fail-closed，绝不静默退回内存 Map。
  - 新增 `ioredis` 运行时依赖（懒加载、按 URL 缓存客户端、`lazyConnect` + `connectTimeout: 3000` + `maxRetriesPerRequest: 1` + `enableOfflineQueue:false`，失败即丢弃客户端，避免离线队列积压与 silent fallback）；测试用 `fengari` devDependency。
  - `consumeBrakeApprovalNonce` 改为异步统一入口：Redis URL → Redis Lua；FILE → SQLite；二者同时配置 → 歧义配置 `APPROVAL_STORE_UNAVAILABLE` fail-closed；均未配置 → 本地开发内存 Map。`authorizeBrakeCall` 改为 `async` 并在 6 个刹车处理器的审批/广播前 `await` 消费结果（消费成功后才继续签名/广播）。
  - 生产/严格启动 preflight `brakeProtectionConfigErrors` 更新为：`MCP_BRAKE_NONCE_STORE_FILE` 与 `MCP_BRAKE_NONCE_STORE_REDIS_URL` **恰好配置一个**；均缺失、同时配置、Redis URL 非法（协议不是 redis/rediss 或无 hostname）均拒绝启动，错误信息不回显 URL（避免泄露密码）。
  - **诚实边界**：Lua 语义测试使用本地 Lua VM（fengari）+ 内存 Redis 命令模拟器验证脚本行为（唯一消费/并发仅一次成功/过期清理/键 TTL/多实例共享拒绝重放）并用真实 `ioredis` 连接不可达地址（`redis://127.0.0.1:1`）验证 fail-closed；**未连接真实 Redis 服务/集群/哨兵**做持久化（AOF/RDB）、主从切换、超时与监控演练；单 key ZSET 为原子性优先参考实现，高写入需分片；时钟依赖多实例 NTP 同步；transport/mTLS 鉴权、审批限流与审批人密钥轮换仍属后续任务。
- **测试**：新增 `mcp-server/test/mcp-brake-nonce-redis.test.js` **4 个用例**（Lua 语义与键 TTL、并发/非法参数/客户端异常 fail-closed、preflight 与统一入口歧义配置、真实 ioredis 连接不可达 fail-closed）；`mcp-brake-approval.test.js` 任务 12 用例补 Redis 不可达处理器路径广播前拒绝（文件 11/11）；`mcp-server` 全量 **304/304 pass**；根 Node 全量 **873/873 pass**（任务 13 后实测）。

#### 任务 14 补充：MCP local legacy 单控改为显式 opt-in 降级（P1-5 / R-P1-5-REVOKE）

- **修改前**：`isBrakeProtectionRequired(env, profile)` 在 `CHAIN_PROFILE=local` 且未配置 approver/callerToken 等保护 env 时返回 `false`，`authorizeBrakeCall` 直接放行 legacy 单控路径（任何人可调用刹车工具驱动服务端 owner/emergency 私钥广播）；默认本地部署无认证、无二次审批，且容易误用于非本地/演练环境。
- **修改后**（`mcp-server/src/brake-approval.js`、`server.js`、测试）：
  - 新增 `isLegacyBrakeLocalOptIn(env, profile)`：仅当 `profile === 'local'`、显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1`、`NODE_ENV !== 'production'`、`AUDIT_PRODUCTION_STRICT !== '1'`、`MCP_BRAKE_REQUIRE_APPROVAL !== '1'`，且未配置任何刹车保护 env（approver/callerToken/nonce store file/redis URL）时返回 true；任一不满足即 false。
  - `isBrakeProtectionRequired` 改为 `!isLegacyBrakeLocalOptIn(...)`：**默认所有 profile（含 local）都强制 callerToken 认证 + 独立审批人二次签名 + 共享 nonce 消费**，缺配置返回 `CALLER_AUTH_NOT_CONFIGURED`/`BRAKE_APPROVAL_NOT_CONFIGURED`，广播前 fail-closed。
  - `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 为显式本地开发降级开关；设置后若同时配置任何保护 env 或 `MCP_BRAKE_REQUIRE_APPROVAL=1`/生产严格模式，也被忽略并继续强制保护。
  - 既有刹车工具入口/角色签名/审计测试 `mcp-smart-account-brakes.test.js` 聚焦工具本体，显式设置 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 保留 legacy 本地模式；`mcp-brake-approval.test.js` 新增 handler 用例验证默认 local 无配置被拒（`CALLER_AUTH_NOT_CONFIGURED`，链上未冻结）以及显式 opt-in 后才走 legacy。
  - **诚实边界**：legacy 降级路径仍保留且可通过环境变量开启（仅供本地开发）；生产/严格 preflight 仍要求 approver/token + 恰好一个 nonce 存储；transport/mTLS 调用方鉴权、审批限流与审批人密钥轮换仍属后续任务。
- **测试**：`mcp-brake-approval.test.js` 新增 1 个用例（总数 **12/12 pass**，含任务 14 默认 fail-closed 与显式 opt-in 验证）；`mcp-server` 全量 **305/305 pass**；根 Node 全量 **874/874 pass**（任务 14 后实测）。

#### 任务 15 补充：MCP callerToken 可插拔 transport 鉴权（P1-5 / R-P1-5-REVOKE）

- **修改前**：`callerToken` 只能通过刹车工具参数传递（LLM/日志可见）；HTTP/网关部署无法把 transport 层 mTLS/Authorization 认证结果注入 MCP server，长期共享 token 暴露在模型上下文。
- **修改后**（`brake-approval.js`、`server.js`、测试）：
  - 新增 `MCP_BRAKE_CALLER_AUTH_MODE=arg|transport`（默认 `arg`）与 `resolveBrakeCallerAuthMode`；非法值按 `BRAKE_PROTECTION_CONFIG_INVALID` fail-closed。
  - `transport` 模式：`createServer({ brakeCallerAuth })` 必须注入受信 provider（对象或异步函数，返回 `{ authenticated: true, callerId }`）；未注入则启动抛 `BRAKE_TRANSPORT_AUTH_MISSING`；调用时 provider 未认证/缺少 callerId → `CALLER_AUTH_REQUIRED`；provider 抛错 → `CALLER_AUTH_INVALID`；工具参数里若仍传 `callerToken` → `CALLER_AUTH_TOKEN_NOT_ACCEPTED`（不再接受/读取参数 token）。6 个刹车处理器通过 serverContext 传递 provider。
  - `transport` 模式生产 preflight 不再要求 `MCP_BRAKE_CALLER_TOKEN`（仍要求 approver + 恰好一个 nonce 存储）；显式配置任何 `MCP_BRAKE_CALLER_AUTH_MODE` 时 local legacy opt-in 无效。
  - **诚实边界**：本仓库仍只提供 stdio/InMemoryTransport MCP server，**未实现 HTTP/mTLS 网关本身**；本任务交付的是可插拔鉴权接口、fail-closed 校验与测试，部署方需在真实 HTTP/stdio 网关/侧车中完成 mTLS/身份认证后注入 provider；`callerId` 的审计追溯依赖 provider 返回可信身份。
- **测试**：`mcp-brake-approval.test.js` 新增 2 个用例（`arg/transport` 配置与 preflight；transport provider 未认证/工具参数 token 拒绝/provider 异常/成功审计 callerId）；文件 **14/14 pass**；`mcp-server` 全量 **307/307 pass**。

#### 任务 16 补充：MCP 刹车调用限流与审批人/调用方密钥轮换（P1-5 / R-P1-5-REVOKE）

- **修改前**：刹车工具无调用频率限制（有效凭证/审批可高频触发广播与 nonce 存储写入）；审批人地址与 callerToken 只支持单值，轮换需停机替换且无重叠期。
- **修改后**（`brake-approval.js`、`server.js`、测试）：
  - 新增每调用方固定窗口限流：`MCP_BRAKE_RATE_LIMIT_MAX`（默认 20，1..10000）、`MCP_BRAKE_RATE_LIMIT_WINDOW_MS`（默认 60000，1..3600000）；`resolveBrakeRateLimitConfig`、`consumeBrakeRateLimit`；超限抛 `BRAKE_RATE_LIMITED`（在审批校验/nonce 消费/广播之前拒绝）；认证前未通过不消耗配额；legacy local 路径按 `legacy-local` 键限流；`__resetSmartAccountForTest` 清空限流状态。
  - 新增密钥轮换重叠：`MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES`（逗号分隔合法地址，与当前 approver 共同接受；轮换审批人移除旧地址后旧签名 `APPROVAL_SIGNER_MISMATCH`；旧审批人若等于 owner/emergency → `APPROVER_IS_OPERATION_KEY`）；`MCP_BRAKE_CALLER_TOKEN_PREVIOUS`（逗号分隔每项 ≥16 字符，timingSafeEqual 比对；移除后 `CALLER_AUTH_INVALID`）。preflight 校验全部旧配置合法性。
  - **诚实边界**：限流状态为**单进程内存固定窗口**，多实例部署需在 API 网关/共享 Redis 做全局限流（本任务未实现分布式限流）；轮换仍通过环境变量清单运维，未接入 HSM/密钥管理平台自动轮换；旧审批人/旧 token 在清单中保留期间仍可签名/调用，运维需在重叠期后主动移除。
- **测试**：`mcp-brake-approval.test.js` 新增 1 个用例（限流配置/窗口/调用方隔离/超限、preflight 非法配置、旧 token 与旧审批人重叠期可用及移除后拒绝、旧审批人禁止为 owner）并在任务 15 handler 测试中断言限流拦截 `BRAKE_RATE_LIMITED`；文件 **15/15 pass**；`mcp-server` 全量 **308/308 pass**。

#### 任务 17 补充：pause/resume 与 freeze/unfreeze 冷却结束成功路径时间推进集成测试（P1-5 / R-P1-5-REVOKE）

- **修改前**：既有测试仅覆盖冷却期内 `CooldownActive` 失败透传，未验证推进 1 小时冷却后 `resume`/`unfreeze` 的完整成功路径（审批、签名、广播、回读、审计）。
- **修改后**（`packages/chain-eth/test/helpers/local-chain.mjs`、`mcp-server/test/mcp-brake-approval.test.js`）：
  - 本地 EVM 测试链 `LocalChain` 增加 `evm_increaseTime` / `evm_mine` JSON-RPC 测试方法（调用已有内部 `advanceTime`），支持冷却/过期/滚动窗口时间推进。
  - 新增任务 17 集成用例：`pause` 成功 → 冷却期内 `resume` 返回 `CooldownActive` 且仍 paused → `evm_increaseTime(3601)` → 新 nonce `resume` 成功、链上 paused=false、审计 `account.resume` ok=true/callerId/approvalNonce/paused=false；`freeze`/`unfreeze` 同理验证 frozen=false 与审计。
  - **诚实边界**：时间推进是在本地 `@ethereumjs` 测试链（非真实测试网/anvil）上模拟；真实网络区块时间、gas 价格波动与多节点确认仍需测试网演练。
- **测试**：`mcp-brake-approval.test.js` 新增 1 个用例（文件 **16/16 pass**）；`mcp-server` 全量 **309/309 pass**；根 Node 全量 **878/878 pass**（任务 17 后实测）。

#### 任务 18 评估：`node:sqlite` experimental 依赖

- **现状**：`createSqliteSpendLedger`（`packages/guardrail-x402/src/index.js`）与 `consumeSqliteBrakeApprovalNonce`（`mcp-server/src/brake-nonce-store.js`）动态 `require('node:sqlite')`；Node 运行时标记为 experimental（Stability 1.1，加载会输出 `ExperimentalWarning: SQLite is an experimental feature`），API 可能随 Node 版本变化；仅在配置 SQLite 路径时导入/使用，运行在 Node ≥ 22.5（缺失时均 fail-closed：账本构造抛错 / `APPROVAL_STORE_UNAVAILABLE`），不会静默退回内存。
- **评估替代**：`better-sqlite3`/`sqlite3` 需原生模块编译与预编译二进制供应链（CI Windows/Linux 矩阵复杂度高）；`sql.js` 为 WASM 内存库，无多进程文件锁，不适合作为多实例共享账本；Redis/DB 是跨主机生产推荐（任务 8/13 适配器）。
- **结论与缓解**：保留 `node:sqlite` 作为**本地/同机参考适配器**，不做跨主机生产依赖；已隔离为两个 fail-closed 边界模块，CI 矩阵固定 Node 22.x/24.x 以捕获 API 漂移且根 pin 测试防回退；建议生产部署优先使用 Redis/托管数据库适配器；后续若需支持 Node 18 或长期 LTS 稳定性，可将 SQLite 适配器替换为 `better-sqlite3` 实现同一接口（未在本轮变更）。
- **诚实边界**：Node 22.x/24.x 本地均通过，但未在 Node 未来非 LTS 版本或其它 SQLite 实现上验证；实验性警告保留（未通过 `--no-warnings` 掩盖）。

#### 任务 19 补充：SmartAccount 强制根身份绑定 + 根撤销级联（P1-2 协议/合约类）

- **修改前**：`SmartAccount.registerSession` 仅校验 `agentEvmAddress != address(0)`，任意 ECDSA 地址均可被 owner 登记为 agent，链上无法要求其对应 `RootIdentityRegistry` 中已签名的根记录；根被 `revokeRootIdentity`/`rotateRootIdentity`/过期后，已注册会话在 `SmartAccount` 中仍可继续执行（需人工逐条 `revokeSession`），没有 `isRootActive` 运行时校验，也没有级联撤销物化。
- **修改后**（`contracts/solidity/src/SmartAccount.sol`、`packages/chain-eth/src/chain-connection.js`、`contracts/solidity/script/DeploySmartAccount.s.sol`）：
  - 追加存储槽（不改变既有布局）：`RootIdentityRegistry public rootRegistry`、`mapping(bytes32 => bytes32) public sessionRootId`、`mapping(bytes32 => bytes32[]) internal _rootSessions`。
  - `bindRootRegistry(address registry)`（onlyOwner）：`registry` 必须非零且有合约代码；**一经绑定不可更换**（`RootRegistryAlreadyBound`/`RootRegistryInvalid`），防止 owner/攻击者事后替换恶意 registry 绕过绑定；事件 `RootRegistryBound`。
  - `registerSession` 在 `rootRegistry != 0` 时 fail-closed 拒绝（`RootBindingRequired`）；新增 `registerRootBoundSession(SessionRegistration calldata p, bytes32 rootId)`（owner only，calldata struct 规避 13 参数 stack-too-deep）：要求 `rootRegistry` 已绑定、`rootId != 0`、`rootRegistry.isRootActive(rootId)` 为真（存在/未撤销/未轮换/时间窗内）、`rootRegistry.getRoot(rootId).ethAddress == p.agentEvmAddress`，否则分别 `RootRegistryNotBound`/`InvalidRootId`/`RootNotActiveForBinding`/`RootAddressMismatch`；写入 `sessionRootId` 与 `_rootSessions[rootId]`，事件 `SessionRootBound`。
  - `executeFromAgent` 在 session 校验后、签名消费前新增实时根校验：绑定 registry 后要求 `sessionRootId != 0`（否则 `RootBindingRequired`）、`rootRegistry.isRootActive(rootId)`（否则 `RootBindingInactive`）、记录 `ethAddress == session.agentEvmAddress`（否则 `RootAddressMismatch`）。因此根撤销/轮换/过期在**下一笔执行调用点立即生效**（运行时级联），不依赖任何人先物化状态。
  - `cascadeRootRevocation(rootId)`（permissionless）：仅当 `rootRegistry.isRootActive(rootId) == false`（否则 `RootStillActive`）时，遍历 `_rootSessions[rootId]` 把未撤销会话置 `revoked=true` 并 emit `SessionRevoked`，emit `RootRevocationCascaded(rootId, revokedCount, 0)`；幂等（已 revoked 不计数）。另提供 `cascadeRootRevocationPaged(rootId, offset, limit)`（`limit=0` → `InvalidCascadeLimit`；返回 `(nextOffset, revokedCount)`，`nextOffset=0` 表示完成）避免大根会话列表单笔超 gas；`rootSessions(rootId)` 查询绑定列表、`isSessionRootActive(sessionId)` 综合判断、`sessionMaxLoss` 在根未绑定/失效时返回 0。
  - `RootIdentityRegistry.sol` 注释更新为契约：允许 SmartAccount 绑定；链上仍不验 ML-DSA。
  - `ChainConnection` 新增 `bindRootRegistry` / `registerRootBoundSession` / `cascadeRootRevocation`（含参数校验、广播前审计 fail-closed、typed revert 解码）及 `rootRegistry/sessionRootId/isSessionRootActive/rootSessions` 只读包装；`DeploySmartAccount.s.sol` 新增必填 `ROOT_REGISTRY_ADDR` 并在同一广播序列内 `bindRootRegistry`（拒绝部署未绑定根身份的 legacy 账户）。
  - **诚实边界**：① `bindRootRegistry` 对旧部署是可选一次性配置；**未调用它的既有合约实例仍为 legacy/unbound**（`registerSession` 可用，根不生效），需要部署新实例/迁移，不能声称已部署合约自动升级；② `bindRootRegistry` 之后已存在但未绑定根记录的 legacy 会话在执行时会被 `RootBindingRequired` 拒绝（fail-closed，需按新流程重新注册会话）；③ 链上 `RootIdentityRegistry` 仍不验证 ML-DSA（受信 `registryKey` 写清单），`record.ethAddress == session.agentEvmAddress` 是“链下 PQC 根签名声明的地址与链上登记地址一致”，仍**不证明**该 ETH 地址由 PQC 公钥确定性派生；④ 根撤销/轮换/过期在 `executeFromAgent` 实时拒绝，物化 `sessions[].revoked=true` 需有人调用 permissionless 的 `cascadeRootRevocation`（或 paged 版），但未物化前执行路径已不可用，`sessionMaxLoss` 也返回 0；⑤ JS 内存 `SmartAccount` 模拟引擎（`smart-account.js`）与 MCP `smart_account_setup` 默认部署路径本次**未**接入根绑定（MCP 仍按旧 3 参部署 legacy SmartAccount，测试保持兼容）；生产必须使用已绑定 registry 的部署（`DeploySmartAccount.s.sol`/`ChainConnection` 绑定流程）并完成 MCP 路径接线；⑥ 这是协议/ABI/存储变更，需独立安全评审与真实测试网（时间窗、gas、事件/索引）验证。
- **测试**：
  - 新增 `contracts/solidity/test/RootBoundSmartAccount.t.sol` **14 个**：bind owner-only/违约地址/一次性不可更换/事件；绑定后 legacy `registerSession` 拒绝；未绑定 registry 拒绝根绑定注册；未知/零/撤销/过期/未生效/地址不匹配根拒绝；成功绑定与 `sessionRootId/rootSessions/isSessionRootActive/sessionMaxLoss` 视图；根 active 时执行成功；根撤销后执行立即 `RootBindingInactive` 且 `sessionMaxLoss=0`；根过期后拒绝执行；`cascadeRootRevocation` 必须根 inactive（否则 `RootStillActive`）、permissionless、幂等、事件与 `SessionRevoked`；分页级联覆盖全部并处理非法 limit/越界 offset；未绑定 registry 级联拒绝；轮换后旧会话失效/新根新会话可执行；未绑定 legacy 账户原行为回归。
  - 新增 `packages/chain-eth/test/security-root-binding.test.js` **3 个**（本地真实 EVM 链 `@ethereumjs/vm` + 真实 ML-DSA 根记录）：ChainConnection 参数校验 fail-closed；E2E `generateKeyPair` → `createRootIdentityRecord` → `verifyRootIdentityRecord`/`verifyRootIdentityForAddress` → 部署 `RootIdentityRegistry` 并 `registerRootIdentity` → 部署 `SmartAccount` + `bindRootRegistry` → legacy 注册被拒 `RootBindingRequired` → 错误根地址被拒 `RootAddressMismatch` → 正确根绑定注册 → 执行成功 → `revokeRootIdentity` 后 `isSessionRootActive=false`/`sessionMaxLoss=0`/模拟执行 `RootBindingInactive` → `cascadeRootRevocation` 物化 `revoked=true` → 再执行 `SessionRevokedError`；未绑定账户 `registerRootBoundSession` 返回 `RootRegistryNotBound`。
  - 回归：Solidity **122/122 pass**（原 108 + 14；8 个既有 `new SmartAccount` 测试未改仍通过）；chain-eth **111/111 pass**（原 108 + 新 3）；根 Node 全量 **881/881 pass**（原 878 + 新 3）；未删除/篡改任何既有失败测试。

### P1-3 白名单 fail-closed（`8167cac`）

- **修改前**：`guardrail-x402` 缺失维度放行；`chain-eth` JS 缺失维度 `undefined` 放行；Solidity `_inList/_inAddressList` 对空数组返回 `true`；无显式开放语义。
- **修改后**：
  - 四状态 `unconfigured / deny-all / open / allowlist`。
  - `guardrail-x402`：空数组 deny-all；`['*']` 显式开放；`requireScoping:true` 或 `NODE_ENV=production` 时未配置拒绝（默认非生产兼容 legacy）。
  - `chain-eth` JS：缺失/null/空数组归一 `[]`（deny-all）；`*` 显式开放。
  - Solidity：空数组返回 `false`；字符串维度 `keccak256("*")`；地址维度 `"*"` 映射保留哨兵 `address(uint160(1))`；新增注释/常量。**已用 solc 0.8.24 编译 + Foundry v1.11.0 测试：97/97 合约测试通过，含 3 个 P1-3 专项（空数组拒绝/通配开放）**。
- **测试**：guardrail 4 + chain-eth 4 通过；chain-eth 全量 99/91/8（8 为基线 artifact）。

### P1-4 EVM/Solana 安全等级（`8167cac`）

- **修改前**：无机器可读模型，Solana 软约束易被误述为等价保护。
- **修改后**：`chain-sol` 导出 `CHAIN_SECURITY_MODEL`（`off-chain-soft`，`onChainHardLimits/onChainWhitelist/onChainReplayProtection` 全 false）；`chain-eth` 导出 `CHAIN_SECURITY_MODEL`（`on-chain-hard`，全 true）；新增 `docs/security/CHAIN-ENFORCEMENT-MATRIX.md`。
- **测试**：chain-sol 7/7、chain-eth 模型断言通过。**未实现 Solana 链上 Program/PDA 强制**（明确列为未解决）。

### P1-5 审计日志完整性（`49462ee`）

- **修改前**：无 `eventId/seq/agentId/authorizationId/txId/eventType`；落盘失败 `catch {}` 静默吞掉；注释声明多进程不支持；无重复事件防护；尾部删除 legacy 校验 `ok:true`；`verifyAuditAgainstAnchors` 不能严格识别尾部截断；撤销/冻结无审计钩子。
- **修改后**：
  - 保持 `AUDIT_SCHEMA` 旧键集合不变；新增 `AUDIT_EVENT_FIELDS` / `validateAuditEvent`；`recordAudit` 注入 UUID `eventId`、`seq`（严格 +1）、`timestamp`、`instanceId`，补齐身份字段默认 null；调用方传入 `eventId` 可做幂等重试，重复抛 `AUDIT_DUPLICATE_EVENT`（内存 + 跨卷磁盘查重）。
  - 写失败抛 `AuditError(AUDIT_WRITE_FAILED)`，不进入内存环、不推进链；尾行损坏响亮告警并从新链头续写（校验器仍报告损坏）；新增 `assertAuditWritable` / `AUDIT_REQUIRE_DURABLE` / `AUDIT_FAILURE_POLICY` / `isCriticalAuditEvent`；`server.js` 在 setup 部署/注册前与 execute 广播前预检，审计不可用即停止。
  - 多实例：`mkdir` 原子目录锁（含超时/陈旧锁清理）+ 锁内重读文件尾续链。
  - checkpoint sidecar `${file}.checkpoint` + `verifyAuditIntegrity` 跨 `.1`/当前卷校验 hash/prevHash/seq/eventId 并比对 checkpoint/expected tail/count，检测修改、中间/尾部删除、插入、重排、序号乱序、重复事件；legacy `verifyAuditHashChain` 尾部删除语义不变；`verifyAuditAgainstAnchors({strictTail})` 支持严格截断告警。
  - `server.js` 所有 `recordAudit` 补齐 `eventType/agentId/authorizationId/txId`；`SmartAccount` 增加可选审计钩子，`registerSession/revokeSession/pause/resume/freeze/unfreeze/emergencyReduceLimit` 在状态变更前写审计，钩子抛错则操作不生效。
- **测试**：新增 14 个 `mcp-server` 用例 + 2 个 `chain-eth` 用例；审计/轮转子集 73/73 pass；重建 artifact 后全量 `mcp-server` 277/277 pass。

#### 任务 3 补充：审计生产链路闭环

- **修改前**：`ChainConnection` 链上 `registerSession/revokeSession/pause/resume/freeze/unfreeze/emergencyReduceLimit` 直接广播，没有审计 sink；生产环境缺少审计配置强制检查（未设 `AUDIT_LOG_FILE`/`AUDIT_REQUIRE_DURABLE`/锚定参数仍可启动）。
- **修改后**：
  - `ChainConnection` 构造函数与 `createChainConnection/deploySmartAccount` 支持可选 `audit` 回调；7 个特权操作在广播前调用 `_auditBeforeBroadcast()`，事件包含 `tool:'chain_connection'`、`eventType`（`session.register/revoke`、`account.pause/resume/freeze/unfreeze`、`session.limit.reduce`）、`accountId`、`authorizationId/sessionId`、`agentId`、`txId:null`。
  - 审计 sink 抛错或返回 `{ok:false}` 时返回 `{ok:false, code:'AUDIT_WRITE_FAILED', errorName:'AuditWriteFailed', reason}`，**不调用合约广播**（fail-closed）；未注入 audit 时保留旧行为。
  - `server.js` 恢复账户的连接注入 `audit: (event) => recordAudit(event)`，链上特权广播写入统一 hash-chain 审计日志。
  - `audit-log.js` 新增 `auditProductionConfigErrors` / `assertAuditProductionReady`：校验 `AUDIT_LOG_FILE`、`AUDIT_REQUIRE_DURABLE=1`、正整数 `AUDIT_ANCHOR_INTERVAL_MS`、合法 `AUDIT_ANCHOR_CONTRACT`、`AuditAnchor` artifact 存在。
  - `server.js` 启动时若 `NODE_ENV=production` 或 `AUDIT_PRODUCTION_STRICT=1`，调用 `assertAuditProductionReady()`，缺项抛 `AUDIT_PRODUCTION_CONFIG_INVALID` 拒绝启动。
- **测试**：`security-broadcast-audit.test.js` 4 个（7 个操作审计顺序/字段、抛错拒绝广播、返回 ok:false 拒绝广播、无 audit 兼容与透传）；`audit-production-config.test.js` 5 个（缺项枚举、合法通过、非法值、抛错结构、server 严格启动拒绝）。全量更新：`chain-eth` 103/103、`mcp-server` 282/282、root Node 830/830。

## 3. 约束与回滚说明

- 所有改动均在 `security/p0-remediation` 分支提交；未触碰 `main`；任务 3~11 已推送至 `origin/security/p0-remediation`，任务 12~19 为本地提交（未推送）。
- 未修改/删除任何既有失败测试；`audit-hashchain.test.js` 的“删除尾部行 legacy 校验 ok:true”断言保持通过。
- 未全局安装 Foundry；临时使用 Foundry v1.11.0 与 gitignored `bin/solc-0.8.24.exe` 执行 Solidity **122/122** 测试（原 108 + 任务 19 根绑定 14）；未执行真实链上支付/部署。
- 任务 5 Rust 测试使用临时目录中的 MSYS2 MinGW-w64 gcc 与 Rust `stable-x86_64-pc-windows-gnu` 工具链执行；二进制/`target/` 不提交，CI 需固定工具链与 `solana-program` 版本；未构建 SBF、未部署 Solana Program。
- 回滚方式：按提交逆序执行 `git revert`（从任务 18 提交起逆序回退到 `98f2e43`；仅在有明确审批时执行）。
- 状态口径：除明确标注外，所有修复为 **IMPLEMENTED + TESTED（Node 本地）**，**不是** `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
