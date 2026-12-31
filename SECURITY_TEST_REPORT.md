# SECURITY_TEST_REPORT — 第一轮（P0-1 / P0-2）、第二轮（P0-3）、第三轮（P1-1 ~ P1-4）与第四轮（P1-5）

> 日期：2026-12-30
> 分支：`security/p0-remediation`
> 范围：`aegis-vault`

## 1. 执行摘要

| 包 | 原有回归测试 | 新增攻击/验收测试 | 合计 | 通过 | 失败 |
|---|---:|---:|---:|---:|---:|
| `aegis-guardrail-ap2` | 13 | 10（P0-1） | 23 | 23 | 0 |
| `aegis-guardrail-x402` | 30 | 42（P0-2 15 + P0-3 11 + P1-3 4 + 任务2 5 + 任务8 7） | 72 | 72 | 0 |
| `aegis-vault`（agent-keys） | 172 | 12（P1-1 4 + 任务7 8） | 184 | 184 | 0 |
| `aegis-chain-sol` | 6 | 1（P1-4） | 7 | 7 | 0 |
| `aegis-chain-eth` | 92 | 19（P1-3 5 + P1-5 2 + 任务3 4 + 任务4 5 + 任务19 3） | 111 | 111 | 0 |
| `mcp-server` 审计/轮转子集 | 48 | 26（P1-5 14 + 任务3 5 + 任务6 7） | 74 | 74 | 0 |
| `examples` 一致性检查 | 6 | — | 6 | 6 | 0 |
| `mcp-server` 全量 | 263 | 46（P1-5 14 + 任务3 5 + 任务6 7 + 任务9/10/12/14~17 16 + 任务13 4） | 309 | 309 | 0 |

- 修改前已先运行新增攻击测试并记录失败（红）；修复后同一条命令转绿。
- 未执行真实链上支付、未修改部署配置、未提交 `main`、未推送远程。
- **第五轮补跑（2026-12-30）**：下载 pinned solc 0.8.24 至 gitignored `contracts/solidity/bin/` 重建 `out/` artifact，并临时使用 Foundry v1.11.0 运行合约测试；基线 29 个陈旧 artifact 失败已全部消除（chain-eth 99/99、mcp-server 277/277、Solidity 97/97）。
- **任务 2（2026-12-30）**：新增 SQLite 多实例共享预算账本 `createSqliteSpendLedger` + 5 个测试（含 2 个独立进程并发日额度/幂等）；root Node 全量更新为 **821/821 pass**。
- **任务 3（2026-12-30）**：`ChainConnection` 7 个特权操作广播前审计（fail-closed）+ 生产审计配置 preflight + 9 个测试；root Node 全量更新为 **830/830 pass**（chain-eth 103、mcp-server 282）。
- **任务 4（2026-12-30）**：PQC 根身份方案 B——独立 `RootIdentityRegistry` 合约 11 个测试 + `root-identity.js` 链下记录/验签 5 个测试；Solidity 全量 **108/108 pass**，root Node 全量 **835/835 pass**（chain-eth 108、mcp-server 282）。
- **任务 5（2026-12-30）**：Solana `aegis-guard` Program/PDA 源码 + Rust 单元测试 **23/23 pass**（19 policy + 3 instruction + `test_id`；`cargo test` 使用临时 MSYS2 MinGW + Rust GNU 工具链）；**未**构建 SBF、**未**运行 Solana runtime/validator 端到端测试、**未**部署；`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`（新增 `programSource`/`programDeployed:false`），Node 回归仍 **835/835**（chain-sol 7/7）。
- **任务 6（2026-12-30）**：MCP 刹车工具入口 `smart_account_revoke_session` / `smart_account_freeze` / `smart_account_unfreeze`，owner/emergency 角色签名校验、审计广播前 fail-closed、`CooldownActive` 透传、会话 revoked 元数据持久化；新增 `mcp-smart-account-brakes.test.js` **7 个用例**；`mcp-server` 全量 **289/289 pass**，root Node 全量 **842/842 pass**。
- **任务 7（2026-12-30）**：外部 KMS/HSM 签名适配器 `external-signer.js`（无 envelope/password/私钥入进程、HTTP provider TLS/token、签名本地验签 fail-closed、通道守卫）+ **8 个 mock 测试**；`packages/agent-keys` 全量 **184/184 pass**，root Node 全量 **850/850 pass**；仅 mock provider，未接真实 KMS/HSM，本地 `spawnSigner` 父进程失陷仍 NOT ADDRESSED。备注：全量回归首次运行遇到既有 `guardrail-x402` 共享 SQLite 并发打开偶发 `database is locked`（fail-closed 抛错，1/65 失败）；立即重跑该包 **65/65**、随后根全量 **850/850 pass**，本轮未改动该无关模块。
- **任务 8（2026-12-30）**：跨主机共享预算账本适配器 `createRedisSpendLedger`（`src/redis-ledger.js`，单 key 状态 + Redis 服务端 Lua 原子 `EVAL`，任意精度十进制金额，fail-closed）+ **7 个测试**（用 `fengari` 真实 Lua VM + 内存 Redis GET/SET 模拟器执行适配器 Lua 脚本，验证并发不超卖/幂等/状态机/大额精度/guardrail 集成/异常 fail-closed）；`guardrail-x402` 全量 **72/72 pass**，root Node 全量 **857/857 pass**；**未连接真实 Redis 服务/集群**，R-P0-3 生产集成验证仍打开。
- **任务 9（2026-12-30）**：MCP 特权刹车工具调用方认证 + 二次审批（`mcp-server/src/brake-approval.js` + `server.js`）：`callerToken` 常量时间认证、独立审批人 EIP-191 签名绑定 action/accountId/contractAddress/actor/sessionId/nonce/expiresAt、TTL 上限、nonce 防重放、审批人不得等于 owner/emergency、生产严格启动 preflight、审计/响应记录 callerId/approvalNonce；**8 个测试**；`mcp-server` 全量 **297/297 pass**，root Node 全量 **865/865 pass**；残余：nonce 仅进程内存单进程防重放、callerToken 走工具参数（HTTP 应改 transport 鉴权）、审批人密钥托管/审批 UI 未部署、本地开发无保护 env 保持 legacy。
- **任务 10（2026-12-30）**：补齐 `smart_account_pause` / `smart_account_resume` / `smart_account_emergency_reduce_limit` MCP 工具（复用任务 9 认证+二次审批+审计包装；reduce 审批绑定 sessionId 与 maxPerTx/maxDaily params，reduce-only 由合约 `SelfEscalationRejected` 强制）+ **2 个测试**（总数 10）；`mcp-server` 全量 **299/299 pass**，root Node 全量 **867/867 pass**；残余同任务 9（nonce 单实例、token 走工具参数、审批人运维），pause/resume 成功路径受 1 小时冷却限制（测试验证鉴权通过后透传 CooldownActive）。
- **任务 11（2026-12-30）**：CI 固定工具链与全量回归配置：Foundry v1.11.0、solc 0.8.24、Node 22.x/24.x、Rust 1.101.0 + `cargo test --locked`、`security/**` 分支触发、全量 `npm test`；新增 `test/ci-toolchain-pins.test.js` **1 个测试**；root Node 全量 **868/868 pass**；**未实际触发 GitHub Actions**，首次真实 CI 运行仍是环境验证缺口。
- **任务 12（2026-12-30）**：MCP 刹车审批 nonce 持久化/共享存储 `brake-nonce-store.js`：`MCP_BRAKE_NONCE_STORE_FILE` 配置后使用 `node:sqlite`（`BEGIN IMMEDIATE` + 过期清理 + `INSERT OR IGNORE` 唯一消费），重复 `APPROVAL_REPLAYED`，不可用 `APPROVAL_STORE_UNAVAILABLE` fail-closed；生产严格 preflight 强制要求该路径；新增 **1 个测试**（`mcp-brake-approval.test.js` 11/11）；`mcp-server` 全量 **300/300 pass**，root Node 全量 **869/869 pass**；残余：跨主机集中式 Redis/DB nonce 适配器未实现，SQLite 文件仅覆盖同机/共享卷多实例与重启。
- **任务 13（2026-12-30）**：MCP 跨主机 Redis approval nonce store `MCP_BRAKE_NONCE_STORE_REDIS_URL`（服务端 Lua 单 key ZSET 原子唯一消费 + 过期清理 + 键 TTL；`ioredis` 懒加载，连接失败/异常/非法响应 `APPROVAL_STORE_UNAVAILABLE` fail-closed；`consumeBrakeApprovalNonce`/`authorizeBrakeCall` 改异步并接入 6 个处理器；preflight 要求 file/redis URL 恰好其一、非法 URL 拒绝）；新增 `mcp-brake-nonce-redis.test.js` **4 个测试**（fengari 真实 Lua VM + 内存 Redis 模拟器验证语义、并发/参数/异常、preflight 与歧义配置、真实 ioredis 不可达 fail-closed），`mcp-brake-approval.test.js` 增加 Redis 不可达处理器路径断言（仍 11/11）；`mcp-server` 全量 **304/304 pass**，root Node 全量 **873/873 pass**；**未连接真实 Redis 服务/集群**做持久化/故障切换验证。
- **任务 14（2026-12-30）**：MCP local legacy 单控改显式 opt-in：`isBrakeProtectionRequired` 默认所有 profile（含 local）返回 true，新增 `isLegacyBrakeLocalOptIn` 仅当 `profile=local` + 显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` + 非 production/strict + 未设 `MCP_BRAKE_REQUIRE_APPROVAL=1` + 未配置任何保护 env 时允许 legacy；`mcp-smart-account-brakes.test.js` 显式 opt-in 保留工具本体测试；`mcp-brake-approval.test.js` 新增 handler 用例（默认 local 无配置调用 freeze 被拒 `CALLER_AUTH_NOT_CONFIGURED` 且链上未冻结；显式 opt-in 后 legacy freeze 成功）；`mcp-server` 全量 **305/305 pass**，root Node 全量 **874/874 pass**。
- **任务 15~18（2026-12-30）**：任务 15 `MCP_BRAKE_CALLER_AUTH_MODE=arg|transport` 可插拔 transport 鉴权 provider（缺 provider 启动 `BRAKE_TRANSPORT_AUTH_MISSING`、未认证 `CALLER_AUTH_REQUIRED`、provider 抛错 `CALLER_AUTH_INVALID`、工具参数 token 拒绝 `CALLER_AUTH_TOKEN_NOT_ACCEPTED`、成功审计 callerId；transport preflight 不要求 callerToken）；任务 16 每调用方单进程固定窗口限流（`BRAKE_RATE_LIMITED`）与 `MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES`/`MCP_BRAKE_CALLER_TOKEN_PREVIOUS` 轮换重叠（旧值可用、移除后拒绝、旧审批人禁止为 owner/emergency）；任务 17 本地 `@ethereumjs` 测试链增加 `evm_increaseTime`/`evm_mine`，集成验证 pause→冷却期内 resume 拒→推进 1h→resume 成功（paused=false、审计 ok/callerId/nonce）及 freeze/unfreeze 同理；任务 18 完成 `node:sqlite` experimental 依赖评估（见 `SECURITY_FIXES.md`）。`mcp-brake-approval.test.js` **16/16 pass**，`mcp-server` 全量 **309/309 pass**，root Node 全量 **878/878 pass**。
- **任务 19（2026-12-30）**：SmartAccount 强制根身份绑定 + 根撤销级联（协议/合约类）：`SmartAccount.sol` 新增 `bindRootRegistry`（owner、一次性不可更换）、`registerRootBoundSession(SessionRegistration,rootId)`（要求 `RootIdentityRegistry.isRootActive(rootId)` 且 `record.ethAddress == agentEvmAddress`）、`executeFromAgent` 实时根 active/地址校验（撤销/轮换/过期即时 `RootBindingInactive`、`sessionMaxLoss=0`）、permissionless 幂等 `cascadeRootRevocation` 及分页版物化 `sessions[].revoked=true`；`ChainConnection` 新增对应方法与只读包装；`DeploySmartAccount.s.sol` 必填 `ROOT_REGISTRY_ADDR` 并绑定。新增 `contracts/solidity/test/RootBoundSmartAccount.t.sol` **14/14 pass**（含 bind 权限/不可更换、legacy 注册拒绝、各类无效根拒绝、执行成功、根撤销/过期即时拒绝、级联权限/幂等/分页、轮换、未绑定 legacy 回归）；新增 `packages/chain-eth/test/security-root-binding.test.js` **3/3 pass**（ChainConnection 参数校验 + 本地真实 EVM 链 E2E：ML-DSA 根记录→链下验签→链上 registry 注册→bind→legacy 拒绝→地址不匹配拒绝→根绑定注册→执行成功→根撤销后 `RootBindingInactive`/`sessionMaxLoss=0`→级联 `revoked=true`→`SessionRevokedError`；未绑定账户拒绝注册）。Solidity 全量 **122/122 pass**（原 108 + 14），chain-eth **111/111 pass**（原 108 + 3），根 Node 全量 **881/881 pass**（原 878 + 3）；未删除/篡改任何既有失败测试。**诚实边界**：未调用 `bindRootRegistry` 的旧部署仍 legacy/unbound；链上仍不验 ML-DSA、不证明公钥确定性派生；JS 模拟引擎与 MCP `smart_account_setup` 默认路径未接入；协议变更需独立评审与真实测试网验证。
- 工具链需在 CI 固定：solc 0.8.24 路径与 Foundry 版本应写入 CI/文档；本地临时下载产物不提交仓库。

## 2. 执行命令

```powershell
# 修改前（红）
cd packages/guardrail-ap2
node --test test/security-attack.test.js

cd packages/guardrail-x402
node --test test/security-attack.test.js
node --test test/security-budget.test.js

# 修改后（绿）
cd packages/guardrail-ap2 && npm test
cd packages/guardrail-x402 && npm test
cd packages/agent-keys && npm test
cd packages/chain-sol && npm test
cd packages/chain-eth && npm test   # 仍有 8 个基线 artifact 失败，无新增

cd ../..
node scripts/check-guardrail-examples.mjs
```

## 3. 修改前失败证据（摘要）

- `guardrail-ap2`：`ctx.total` 覆盖 `snapshot.amount` 未抛错；`verifyCosignature` 对重新签名的 101 金额、替换币种/收款人/资产/链、明细合计不一致均返回 `ok:true`。
- `guardrail-x402`：`verifySettlement` 未导出；`withGuardrail` 在 `payment.amount`/`payment.payTo` 被改写后仍调用 `doPayment`。
- `guardrail-x402`（P0-3）：缺少 `reservation_id`、状态机、`settle/fail/getReservation` 生命周期与 `createFileSpendLedger`；重复提交/重启/超时场景失败。

## 4. 攻击测试矩阵（本轮覆盖）

### P0-1 AP2（`packages/guardrail-ap2/test/security-attack.test.js`）

| 攻击场景 | 用例 | 结果 |
|---|---|---|
| 授权 100，支付 101 | `ctx.total='101'` 构造被拒绝 | PASS |
| 授权 100，改为 1000 | `ctx.total='1000'` 构造被拒绝 | PASS |
| 订单明细合计与总额不一致 | `60+50 != 100` 构造被拒绝 | PASS |
| 正常一致明细（防过度拦截） | `40+60 = 100` 正常生成 | PASS |
| 重新签名后金额 101 | `verifyCosignature` 拒绝 | PASS |
| 币种/资产不一致 | 改为 `USDT` 被拒绝 | PASS |
| 修改收款人 | 替换 recipient 被拒绝 | PASS |
| 修改资产合约地址 | 替换 asset 合约被拒绝 | PASS |
| 修改 Chain ID | 改为 `ethereum` 被拒绝 | PASS |
| 修改订单明细但保留原签名 | payload hash mismatch 拒绝 | PASS |
| 重新签名但明细合计不一致 | contents sum 校验拒绝 | PASS |

### P0-2 x402（`packages/guardrail-x402/test/security-attack.test.js`）

| 攻击场景 | 用例 | 结果 |
|---|---|---|
| 统一结算验证入口存在 | `verifySettlement` 导出 | PASS |
| 合法快照+结算 | 验证通过并消费 nonce | PASS |
| 金额 100 -> 101 | 拒绝且不消耗 nonce | PASS |
| 金额 100 -> 1000 | 拒绝 | PASS |
| 币种/资产替换 | `USDT` 拒绝 | PASS |
| 收款人替换 | 不同地址拒绝 | PASS |
| 链替换 | `ethereum` 拒绝 | PASS |
| requestId 替换 | 拒绝 | PASS |
| agentId 替换 | 拒绝 | PASS |
| purpose 替换 | 拒绝 | PASS |
| nonce 不一致 | 拒绝 | PASS |
| 过期快照 | 拒绝（expired） | PASS |
| 同一快照重复结算 | 第二次拒绝（already consumed） | PASS |
| 授权后篡改金额 | `withGuardrail` 拒绝，`doPayment` 未调用 | PASS |
| 授权后篡改收款人 | `withGuardrail` 拒绝，`doPayment` 未调用 | PASS |

### P0-3 预算/状态机（`packages/guardrail-x402/test/security-budget.test.js`）

| 攻击/验收场景 | 结果 |
|---|---|
| 两个 guardrail 实例共享账本并发 60+60 对 100/日额度 | 仅 1 个 ALLOW，预占 60（PASS） |
| reservation_id 唯一；结算前只算 pending 不算 spent | PASS |
| 同一 idempotencyKey 重复提交（含满额度场景） | DENY duplicate，不重复占用/不二次授权（PASS） |
| 并发重复 idempotencyKey | 恰好 1 个 ALLOW（PASS） |
| 相同 key 不同金额 | 拒绝 duplicate conflict（PASS） |
| 失败预占（fail）释放额度，允许同 key 重试 | PASS |
| 签名失败自动标记 FAILED 并释放额度 | PASS |
| 超时预占（TTL 过期）被回收为 EXPIRED，不长期占额度 | PASS |
| 文件账本重启后已消费仍计入日额度 | PASS（60 已消费，重启后 60 被拒、40 通过） |
| 多实例共享 SQLite 账本（任务 2） | `security-shared-ledger.test.js` 5 用例：状态机/TTL、2 进程并发 5×300(max=1000) 仅 3 笔成功、跨进程幂等、跨进程 settle、guardrail 注入共享账本 | PASS（5/5，重复运行 3 次不抖动） |
| ChainConnection 广播前审计（任务 3） | `security-broadcast-audit.test.js` 4 用例：7 个特权操作审计先于广播、sink 抛错/返回 ok:false 拒绝广播、未注入 audit 兼容与透传 | PASS（4/4） |
| 生产审计配置 preflight（任务 3） | `audit-production-config.test.js` 5 用例：缺项枚举、合法通过、非法 interval/contract/artifact、assert 抛错、server 严格启动拒绝 | PASS（5/5） |
| 跨日规则：UTC 00:00 重置，非本地午夜 | PASS |
| `withGuardrail` 成功后 PENDING→SETTLED，失败后 FAILED 且不计 spent | PASS |

### 第三轮（P1-1 ~ P1-4）

| 项 | 测试/证据 | 结果 |
|---|---|---|
| P1-1 威胁模型 | `SIGNER_SECURITY_MODEL` 标记父进程失陷为 `not-addressed`、`kmsBacked:false`；源码不再出现 "Addressed: Parent process fully compromised" | PASS（4/4） |
| P1-1 防泄漏 | 密码/长 hex 脱敏；错误 init 不回显密码；失败时杀死 worker 不留孤儿 | PASS |
| 跨主机共享预算账本（任务 8） | `redis-ledger.test.js`：真实 Lua 脚本经 fengari + 内存 Redis 模拟器执行；两客户端并发 10×300(max=1000) 仅 3 笔成功、并发同幂等键仅 1 笔、状态机/部分结算/TTL/超预占拒绝/release、大额 >MAX_SAFE_INTEGER 精度、guardrail 注入并发仅 1 ALLOW、Redis 异常/非法响应 fail-closed | PASS（7/7）；**未接真实 Redis 服务/集群** |
| MCP nonce 持久化/共享存储（任务 12） | `mcp-brake-approval.test.js`：SQLite 消费后全新 memoryStore 仍 APPROVAL_REPLAYED、表内 1 条记录；过期 nonce 清理后可复用；路径为目录时 APPROVAL_STORE_UNAVAILABLE；处理器在存储不可用时广播前拒绝且链上未冻结；空路径 fail-closed；freeze 成功断言 nonce 已落 SQLite；任务 13 补充 Redis URL 不可达时处理器广播前拒绝且链上未冻结 | PASS（文件 11/11）；同机/共享卷多实例与重启有效 |
| MCP Redis nonce store（任务 13） | `mcp-brake-nonce-redis.test.js`：fengari 真实 Lua VM + 内存 Redis（ZREMRANGEBYSCORE/ZADD NX/ZRANGE/PEXPIREAT）验证首次消费/重放 APPROVAL_REPLAYED/过期清理复用/第二实例共享拒绝/键 TTL；10 并发同 nonce 仅 1 成功；非法 expiresAt/nonce/缺客户端在调用 Redis 前拒绝；客户端异常/非法响应 APPROVAL_STORE_UNAVAILABLE；preflight 仅 Redis URL 通过、FILE+REDIS 歧义拒绝、非法 URL 拒绝；真实 ioredis 连接 `redis://127.0.0.1:1` 不可达 fail-closed | PASS（4/4）；**未连接真实 Redis 服务/集群**，持久化/主从切换/超时监控仍为外部验证缺口 |
| MCP local legacy opt-in（任务 14） | `mcp-brake-approval.test.js`：默认 local 无保护 env 调用 freeze 被拒 `CALLER_AUTH_NOT_CONFIGURED` 且链上未冻结；显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 后 legacy 单控 freeze 成功；纯函数矩阵验证 opt-in 在 testnet/production/strict/REQUIRE_APPROVAL/任一保护 env 存在时均被忽略；`mcp-smart-account-brakes.test.js` 显式 opt-in 保留工具本体测试 | PASS（新增 1，文件 12/12 当时；现 16/16） |
| MCP transport 鉴权/限流轮换（任务 15~16） | `mcp-brake-approval.test.js`：arg/transport 模式解析与非法值失败；transport preflight 不要求 callerToken；createServer transport 无 provider `BRAKE_TRANSPORT_AUTH_MISSING`；provider 未认证/抛错/工具参数 token 分别拒绝；成功审计 callerId；限流配置边界与固定窗口/调用方隔离/超限 `BRAKE_RATE_LIMITED`；handler 限流拦截；preflight 非法限流/轮换配置；旧 callerToken/旧审批人重叠期可用、移除后拒绝、旧审批人为 owner 被拒 | PASS（+3，文件 15/15 当时） |
| MCP 冷却结束成功路径（任务 17） | `local-chain.mjs` `evm_increaseTime`/`evm_mine`；`mcp-brake-approval.test.js` pause→早期 resume `CooldownActive`→推进 3601s→resume 成功（paused=false、审计 account.resume ok/callerId/approvalNonce/paused=false）；freeze/unfreeze 同理（frozen=false、审计 account.unfreeze） | PASS（+1，文件 16/16；mcp 309/309） |
| CI 工具链固定（任务 11） | `test/ci-toolchain-pins.test.js`：security/** 触发、禁止浮动 Foundry/Rust 版本、禁止 Node<22.5、Foundry v1.11.0 双 job、forge 命令 `--use 0.8.24`、foundry.toml pinned solc、全量 npm test、Solana Rust 1.101.0 + `cargo test --locked`、锁文件存在 | PASS（1/1）；**未实际触发 GitHub Actions** |
| MCP 刹车补充工具（任务 10） | `mcp-brake-approval.test.js` 新增：pause/resume/reduce 工具注册；pause 缺审批/错 action/合法成功并审计；resume 错 actor 拒绝、合法审批通过后透传 CooldownActive 并写失败审计；reduce 参数规范化、审批 params 篡改拒绝、提高上限合约 SelfEscalationRejected、合法降低链上生效并审计、重放拒绝 | PASS（新增 2，文件 10/10） |
| MCP 刹车调用方认证/二次审批（任务 9） | `mcp-brake-approval.test.js`：preflight 缺项/强制策略；callerToken 缺失/错误/不泄露；审批签名参数绑定、过期、TTL 过长、错审批人、审批人等于操作密钥、重放；freeze 缺/错 token/审批广播前拒绝；合法 freeze 成功 + 审计 callerId/approvalNonce + 重放拒绝仅 1 次成功审计；revoke sessionId/actor 错配拒绝 + 合法成功；生产严格启动缺配置拒绝 | PASS（8/8）；残余：nonce 仅进程内存单实例防重放，未接集中存储/审批 UI |
| P1-1 外部 KMS/HSM 适配（任务 7） | `external-signer.js`：无 envelope/password/privateKey 的 handle；mock remote signer 签发并本地 ML-DSA 验签；signMessage 拒绝 hash/asset-intent；signIntent 金额绑定与策略 fail-closed；错密钥拒绝；HTTP TLS 边界/401 不泄露 token/超时；close 拒绝 | PASS（`security-external-signer.test.js` 8/8）；仅 mock provider，未接真实 KMS/HSM，R-P1-1 仍打开 |
| P1-2 PQC 身份（任务 4） | 链下 `RootIdentityRecord` ML-DSA 签名/验签（字段篡改/时间窗/supersedes/派生地址一致）5 用例；独立 `RootIdentityRegistry` 注册/轮换/撤销/权限/时间窗 11 用例；不改 `SmartAccount`；链上不验 ML-DSA、受信 `registryKey` | PASS（chain-eth `security-root-identity.test.js` 5/5 + Solidity `RootIdentityRegistryTest` 11/11）；诚实边界见评估文档 §5.3 |
| P1-3 空白白名单 | guardrail-x402：未配置(requireScoping)拒绝、`[]`拒绝、`['*']`开放、显式白名单；chain-eth：缺失/空数组拒绝、`['*']`开放、显式白名单 | PASS（guardrail 4 + chain-eth 4） |
| P1-3 Solidity | `_inList/_inAddressList` 空数组拒绝、字符串/地址维度 `*` 显式开放 | PASS（`WhitelistFailClosedTest` 3/3，全套合约 97/97） |
| P1-4 EVM/Solana | `CHAIN_SECURITY_MODEL` 导出（eth hard / sol soft）+ 矩阵文档；任务 5 新增 `contracts/solana/aegis-guard` Program/PDA 源码与 Rust 单元测试（策略/白名单 fail-closed/nonce/日桶/权限/溢出/指令编码/PDA 确定性） | PASS（chain-sol 1 + chain-eth 1；Rust 23/23）；未做 Solana runtime E2E、未构建 SBF、未部署，模型仍 `off-chain-soft` |

### 第四轮（P1-5 审计日志完整性）

| 攻击/验收场景 | 测试文件/用例 | 结果 |
|---|---|---|
| 事件字段完整（eventId/timestamp/agentId/authorizationId/txId/seq/eventType） | `mcp-server/test/audit-integrity-p1-5.test.js` | PASS |
| 前序 hash 成链 + seq 连续 + validateAuditEvent | 同上 | PASS |
| 重复 eventId（同进程/重启后磁盘查重）拒绝且不追加 | 同上 | PASS |
| 写失败抛出 AuditError、不推进链；assertAuditWritable fail-closed / AUDIT_REQUIRE_DURABLE | 同上 | PASS |
| 修改字段 → hash tampered | 同上 | PASS |
| 删除中间行 → prevHash mismatch | 同上 | PASS |
| 删除尾部行 → legacy verify 仍 ok（旧契约） + verifyAuditIntegrity 经 checkpoint 检测 | 同上 | PASS |
| 插入自洽伪造行 / 相邻行重排 → 检测 | 同上 | PASS |
| 重算整链但 seq 乱序 / eventId 重复 → 检测 | 同上 | PASS |
| 多实例（2 个独立进程并发写 24 条）→ seq 1..24、链连续、instanceId 区分、收集器 chainOk | 同上 | PASS |
| 多进程并发重复 eventId → 恰好只落一条 | 同上 | PASS |
| 外部锚定 strictTail 检测尾部截断；默认语义兼容轮转 | 同上 | PASS |
| 灾难恢复：备份 → 损坏 → 校验失败 → 恢复 → 校验通过且锚定一致 | 同上 | PASS |
| 轮转（.1 + 当前卷）后完整性校验通过 | 同上（另含 `metrics-sprint7.test.js` 2 个轮转回归） | PASS |
| SmartAccount 授权/撤销/冻结/暂停审计钩子字段完整；钩子失败操作不生效 | `packages/chain-eth/test/security-audit-hook.test.js` | PASS（2/2） |
| 既有 hash-chain / collector / anchor 回归 | `audit-hashchain.test.js`（11）/ `audit-collector.test.js`（16）/ `audit-anchor.test.js`（21） | PASS（48/48） |

### 尚未覆盖的攻击项（后续轮次）

- ~~P1-2 根身份注册/轮换/撤销的实现与测试（本轮仅评估）~~ → 任务 4 已补齐链下记录签名/验签与独立链上注册表测试；仍**未覆盖**：链上 ML-DSA 验签（未实现）、`SmartAccount` 强制 session 地址等于记录地址（需协议变更）、受信 `registryKey` 去信任化。
- 任务 5 已实现 Solana Program/PDA 源码与 Rust 纯逻辑测试；仍**未覆盖**：SBF 构建、`solana-program-test`/validator 端到端 CPI 与入金/限额/白名单/nonce/撤销/冻结/提取集成测试、部署与独立评审（未通过前 `CHAIN_SECURITY_MODEL` 保持 `off-chain-soft`）。
- ~~P2 文档治理、五级状态体系统一~~ → 已完成主体（见 `SECURITY_RESIDUAL_RISKS.md` §3）。
- ~~第五轮全量回归与六份最终报告补齐~~ → 已完成。

## 5. 回归结果

```
packages/guardrail-ap2: tests 23, pass 23, fail 0
packages/guardrail-x402: tests 65, pass 65, fail 0
packages/agent-keys: tests 176, pass 176, fail 0
packages/chain-sol: tests 7, pass 7, fail 0
packages/chain-eth: tests 108, pass 108, fail 0
mcp-server audit/rotation subset + brakes: tests 85, pass 85, fail 0
  （audit-hashchain 11 + audit-collector 16 + audit-anchor 21 + audit-integrity-p1-5 14 + audit-production-config 5 + mcp-smart-account-brakes 7 + metrics-sprint7 11）
mcp-server full: tests 309, pass 309, fail 0
check-guardrail-examples.mjs: all 6 guardrail examples passed
root npm test 汇总: tests 881, pass 881, fail 0（任务 19 后）
contracts/solidity (forge test v1.11.0 + solc 0.8.24): tests 108, pass 108, fail 0
  （AuditAnchor 7 + IntentVerifier 8 + RootIdentityRegistry 11 + Settlement 13 + SmartAccount 34 + V21 25 + V2 7 + P1-3 WhitelistFailClosed 3）
contracts/solana/aegis-guard (cargo test, GNU target + MSYS2 gcc): tests 23, pass 23, fail 0
  （policy 19 + instruction/PDA 3 + solana-program entrypoint test_id 1；仅纯逻辑/编译，未 runtime E2E、未 SBF、未部署）
```

## 6. 约束确认

- 未修改 `NexusGenesis`。
- 未执行真实资金/链上支付。
- 未修改生产密钥或部署配置。
- 改动仅在 `security/p0-remediation` 分支。
