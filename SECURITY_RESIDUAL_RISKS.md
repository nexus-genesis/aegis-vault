# SECURITY_RESIDUAL_RISKS — 安全整改残余风险与未解决项

> 日期：2026-12-30
> 分支：`security/p0-remediation`（任务 3~11 已推送 `origin/security/p0-remediation`；任务 12~19 为本地提交）
> 范围：`aegis-vault`（`NexusGenesis` 不修改）
> 说明：本清单只记录**修复后仍存在**的风险、环境缺口与未实现能力，不把 `IMPLEMENTED/TESTED` 表述为 `PRODUCTION-READY`。

## 1. 高风险 / 未解决

| ID | 残余风险 | 影响 | 当前状态 | 补偿控制 / 下一步 |
|---|---|---|---|---|
| R-P1-1 | 本地 `spawnSigner` 无法抵御“父进程完全失陷”；任务 7 已提供外部 KMS/HSM 签名适配器（`external-signer.js` / HTTP provider，无 envelope/password/私钥入进程，本地验签 fail-closed），但仅 mock 测试，未接真实 KMS/HSM | 本地路径：父进程持有 envelope+password 可离线解密/驱动签名；外部路径：若父进程持有有效 provider 凭据，仍可在 provider 策略范围内请求签名（依赖 provider IAM/密钥策略/审批/限流） | **本地路径 NOT ADDRESSED；外部适配器 IMPLEMENTED + TESTED（mock）**；R-P1-1 仍打开 | 生产迁移到真实 KMS/HSM/PKCS#11：配置最小权限 IAM/密钥策略、TLS/mTLS、短时凭据轮换、独立审批/限流、监控审计与故障演练；对外不得把 mock 测试表述为已解决父进程失陷 |
| R-P1-2 | 方案 B 已实现独立 `RootIdentityRegistry`（注册/轮换/撤销）与链下 ML-DSA 记录签名/验签；任务 19 起 `SmartAccount.bindRootRegistry` 后强制根绑定会话（`registerSession` 禁用、`registerRootBoundSession` 要求根 active 且 `record.ethAddress == agentEvmAddress`），`executeFromAgent` 实时校验根 active（根撤销/轮换/过期即时拒绝），`cascadeRootRevocation` permissionless 物化 `sessions[].revoked=true`（含分页版），`DeploySmartAccount.s.sol` 必填 `ROOT_REGISTRY_ADDR` 并绑定；但**未调用 `bindRootRegistry` 的既有部署仍为 legacy/unbound**，链上仍不验证 ML-DSA、写入依赖受信 `registryKey`、不证明 ETH 地址由 PQC 公钥确定性派生，JS 内存模拟引擎与 MCP `smart_account_setup` 默认部署路径尚未接入根绑定；链上仍只认 secp256k1 `ecrecover` | 链上 registry 是受信管理员清单 + 链下签名声明，不是 trustless 链上 PQC 验签；旧合约实例与未接线路径仍可能绕过根绑定；物化 `revoked` 依赖有人调用级联（执行路径已实时拒绝） | **IMPLEMENTED + TESTED（本地：Contract 14 + chain-eth E2E 3）**；旧部署迁移、MCP/JS 引擎接线与链上 PQC 验签仍 **NOT IMPLEMENTED** | 新部署使用绑定 registry 的合约与根绑定注册流程（`DeploySmartAccount.s.sol`/`ChainConnection`），并验证链上 `rootRegistry() != 0`；将 MCP `smart_account_setup`/JS 模拟引擎接入根绑定；对旧部署做迁移/新实例替换并调用 `cascadeRootRevocation` 清理；链下服务继续调用 `verifyRootIdentityRecord`/`verifyRootIdentityForAddress` 并拒绝无效记录；将 `recordHash` 锚定到 `AuditAnchor`；按需引入 registry 多签/治理；协议变更需独立安全评审与真实测试网验证；如需链上 ML-DSA 验签另立项评估 |
| R-P1-3-SOL | ~~Solidity 白名单 fail-closed 改动未编译、未测试~~ → **已关闭** | 已用 pinned solc 0.8.24 编译 + Foundry v1.11.0 执行 97/97 合约测试（含 3 个 P1-3 专项：空数组拒绝、`"*"` 开放） | **IMPLEMENTED + TESTED** | CI 需固定 solc 0.8.24 / Foundry 版本并重跑；工具链二进制未提交仓库 |
| R-P1-4-SOL | Solana 路径仍无**已部署/已 runtime 验证**的链上 Program/PDA 硬约束；任务 5 已实现 `contracts/solana/aegis-guard` 源码（session PDA + vault token PDA + 限额/日桶/白名单/过期/nonce/撤销冻结/owner 提取 + SPL CPI）并通过 23 个 Rust 纯逻辑单元测试 | 目前链下服务失陷时 Solana 路径仍无已生效的最后一道链上防线 | **未解决（部分缓解：源码 + 单元测试，未部署）**；`CHAIN_SECURITY_MODEL` 保持 `off-chain-soft`、`programDeployed:false` | 用 Solana 工具链构建 SBF 并运行 `solana-program-test`/validator 端到端测试（初始化/入金/限额/白名单/nonce/过期/撤销冻结/提取/CPI 回滚）；替换占位 Program ID；独立评审与部署后同步 SDK 并切换模型标签 |

## 2. 中风险 / 条件性风险

| ID | 残余风险 | 影响 | 当前状态 | 补偿控制 / 下一步 |
|---|---|---|---|---|
| R-ENV-1 | ~~基线 29 个失败来自陈旧 `SmartAccount.json` artifact；Solidity 94 个测试未执行~~ → **已关闭** | 通过 pinned solc 0.8.24 重建 artifact，Node 816/816 全绿；Foundry v1.11.0 执行 97/97 合约测试通过 | **已解决（2026-12-30 第五轮补跑）** | CI 必须固定 solc 0.8.24 / Foundry 版本并在 Node 测试前重建 `out/`（artifact 被 gitignore） |
| R-ENV-2 | 仓库无覆盖率配置（无 c8/nyc） | 无法量化攻击路径覆盖率 | 度量缺口 | 引入覆盖率工具并把关键不变量/攻击测试纳入门禁 |
| R-P0-1 | AP2 授权快照本身不含订单明细 | 两条明细只要合计等于授权金额，无法证明逐条明细与原订单一致（仅保证“合计不超授权”） | 已知边界（测试覆盖合计校验） | 授权快照需包含订单明细摘要/订单 ID；自定义 `specVersion` 序列化器需自行承担等价字段绑定义务 |
| R-P0-2 | 自定义/非标准序列化器形状未强制覆盖 | 自定义序列化器若产生非标准 `checkout`/`payment_mandate` 形状，内置字段绑定无法覆盖 | 已限定内置 `ap2-v0.2` 完整绑定 | 对外部序列化器要求等价字段校验或拒绝；补充 schema 白名单 |
| R-P0-3 | 内存/文件账本仅单进程/单写者；跨主机共享账本生产集成未验证 | 同机多进程已由 SQLite 解决；任务 8 新增 `createRedisSpendLedger(client)`（单 key 状态 + 服务端 Lua 原子 `EVAL`，任意精度十进制金额，fail-closed），但仅用本地 Lua VM（fengari）+ 内存 Redis GET/SET 模拟器测试 7 例，**未连接真实 Redis 服务/集群**；单 key 全局状态为原子性优先的参考实现，高数据量需按租户分片；历史记录不自动清理 | **同机多进程已缓解（SQLite）+ 跨主机适配器 IMPLEMENTED/TESTED（mock Redis）**；真实 Redis 集成/持久化/故障切换未验证，仍打开 | 生产在真实 Redis（建议托管/哨兵/集群）上演练 AOF/RDB 持久化、主从切换、网络超时与重试、监控告警；按数据量分片并制定历史归档/裁剪；SQLite 不应放在弱一致网络文件系统上 |
| R-P1-3-CFG | `guardrail-x402` 未配置白名单在非 `NODE_ENV=production` 下保持 legacy 放行 | 部署方忘记配置且未设生产环境变量时白名单不生效 | 兼容性选择 | 生产部署强制 `NODE_ENV=production` 或显式 `requireScoping:true`；发布检查清单加入该项；长期考虑默认拒绝破坏性升级 |
| R-P1-3-SENTINEL | Solidity 地址哨兵使用 `address(1)` | 若真实白名单包含 `address(1)` 会出现额外放行 | 已知保留值，需文档/迁移约束 | 迁移时禁止真实收款人使用 `address(1)`；CI 加入守卫测试 |
| R-P1-5-LOCK | 多实例写锁依赖共享文件系统原子 `mkdir` | NFS/弱一致存储或高并发下可能锁失效/吞吐不足；锁超时 10s、陈旧锁 30s 回收 | 参考实现，非分布式锁 | 生产改用集中式 append-only 存储（DB/日志服务）适配器；对锁超时/陈旧锁设置告警 |
| R-P1-5-CHECKPOINT | 本地 `.checkpoint` 与审计文件同目录 | 拥有目录写权限的攻击者可同时删除/篡改二者，从而规避本地截断检测 | 本地辅助检测 | 必须显式开启 `AuditAnchor.sol` 外部锚定，或集中收集器持久化游标（`stale` 检测）；`strictTail` 在关闭轮转/完整保留时启用 |
| R-P1-5-ANCHOR | 链上锚定服务默认关闭；`anchoringKey` 托管需与 relayer 隔离 | 未开启则链上无锚；攻陷 server 可重写并再锚 | 代码已实现 gate/拒绝坏链/重启对齐，但未部署 | 生产开启 `AUDIT_ANCHOR_INTERVAL_MS` 与独立 `AUDIT_ANCHOR_CONTRACT`；审计锚定密钥单独托管/权限隔离；定期复核 `verifyAuditAgainstAnchors` |
| R-P1-5-DURABLE | `AUDIT_REQUIRE_DURABLE=1` 默认关闭（非 production 兼容）；`NODE_ENV=production` 或 `AUDIT_PRODUCTION_STRICT=1` 时已强制审计配置完整 | 生产若绕过 NODE_ENV 且未设 strict，仍可能以非持久模式运行；运维仍需显式配置 | **生产 preflight 已实现 + TESTED**（`assertAuditProductionReady`，缺项拒绝启动）；默认仍为非生产宽容模式 | 生产部署强制 `NODE_ENV=production`（或 `AUDIT_PRODUCTION_STRICT=1`）+ `AUDIT_LOG_FILE` + `AUDIT_REQUIRE_DURABLE=1` + 锚定参数，并纳入发布 preflight/健康检查 |
| R-P1-5-REVOKE | 任务 6/9/10 实现刹车工具入口、callerToken 认证与独立审批人二次审批；任务 12/13 新增 SQLite 同机与 Redis Lua 跨主机 nonce 存储；任务 14 默认所有 profile 强制认证+审批，local legacy 改为显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` opt-in；任务 15 新增 `MCP_BRAKE_CALLER_AUTH_MODE=transport` 可插拔 transport 鉴权 provider（拒绝工具参数 callerToken，缺 provider/未认证 fail-closed）；任务 16 新增每调用方固定窗口限流与 `MCP_BRAKE_APPROVER_PREVIOUS_ADDRESSES` / `MCP_BRAKE_CALLER_TOKEN_PREVIOUS` 密钥轮换重叠；任务 17 新增本地链 `evm_increaseTime`/`evm_mine` 及 pause/resume、freeze/unfreeze 冷却结束成功路径集成测试；任务 18 完成 `node:sqlite` experimental 依赖评估 | 默认 local 必须认证+审批（任务 14）；显式选 `transport` 时仍需部署方在真实 HTTP/mTLS 网关/侧车实现鉴权并注入 provider（本仓库未实现 HTTP/mTLS 网关）；限流状态为单进程内存固定窗口，多实例需网关/共享 Redis 全局限流（未实现分布式限流）；审批人/callerToken 轮换仍为 env 清单运维、未接 HSM/KMS 自动轮换；任务 13 Redis 适配器未连接真实 Redis 服务/集群做持久化/主从切换/监控演练；SQLite 为 `node:sqlite` experimental（Node ≥22.5，fail-closed，未掩盖警告）且不用于跨主机；审批人密钥托管/审批 UI 未部署；时间推进测试在本地 `@ethereumjs` 测试链而非真实测试网 | **工具入口 + 认证/二次审批 + SQLite/Redis nonce + legacy opt-in + transport 鉴权接口 + 限流/轮换 + 冷却成功集成测试 IMPLEMENTED + TESTED（本地）**（`mcp-smart-account-brakes.test.js` 7 + `mcp-brake-approval.test.js` 16 + `mcp-brake-nonce-redis.test.js` 4）；真实 Redis 集群、真实 mTLS 网关与审批运维未完成 | 真实 Redis（托管/哨兵/集群）与非本地链测试网演练；实现真实 HTTP/mTLS 网关或侧车并注入 `brakeCallerAuth`；实现跨实例限流（网关/Redis）；独立托管审批人密钥、审批 UI、轮换与告警流程；生产禁止 `MCP_BRAKE_ALLOW_LEGACY_LOCAL`；若需 Node 18/非 LTS 支持将 SQLite 适配器替换为 better-sqlite3 同接口实现；外部独立安全评审 |
| R-P1-5-CPFAIL | `AUDIT_CHECKPOINT_WRITE_FAILED` 时事件已追加成功 | 调用方收到审计错误但事件已持久化，可能重试产生重复 | 错误详情带 `persisted:true`，可用显式 `eventId` 幂等 | 调用方使用稳定 `eventId` 并处理 `AUDIT_DUPLICATE_EVENT`；考虑将 checkpoint 与审计追加纳入同一原子事务/外部存储 |

## 3. 文档治理 / 流程缺口（P2）

| ID | 缺口 | 影响 | 下一步 |
|---|---|---|---|
| R-P2-1 | 现有文档混用三级与五级状态体系 | 读者可能把 `Implemented` 误读为生产可用 | **本轮主体已处理**：`SECURITY_INVARIANTS.md` 增设五级口径与旧三级映射；README/STATUS 明示最高仅 TESTED；后续可选逐条改写正文旧标签 |
| R-P2-2 | `SECURITY_INVARIANTS.md` 与实现/测试映射需持续维护 | 不变量与测试/源码映射可能漂移 | **本轮已补**：映射表增补 P1-5/审计钩子测试、P1-1 已知风险、P1-3 白名单语义；明确 Solidity 未验证与 29 基线失败；后续随代码变更维护 |
| R-P2-3 | `SECURITY_GAP_ANALYSIS.md`、`SECURITY_AUDIT.md` 等历史文档未同步本轮整改结论 | 历史缺口描述与现状不一致 | **本轮已处理**：`SECURITY_AUDIT.md` 归档标注、`SECURITY.md` 顶部历史范围提示并标注过时承诺、`SECURITY_GAP_ANALYSIS.md` 增补 P1-5 与 GAP-003/004、更新测试计数 |

## 4. 明确未做的事（边界确认）

- 未执行真实链上支付、资金转移、合约部署。
- 未推送 `main`、未合并；任务 3 及之前按用户明确要求推送至 `origin/security/p0-remediation`，任务 4 未推送。
- 未全局安装 Foundry/solc；本轮使用临时下载的 Foundry v1.11.0 与 gitignored `contracts/solidity/bin/solc-0.8.24.exe` 执行 **122/122** 合约测试（原 108 + 任务 19 根绑定 14）；CI 需固定版本并重建 artifact。
- 未全局安装 Solana/Anchor CLI；任务 5 的 Rust 测试使用临时目录 MSYS2 MinGW-w64 gcc 与 Rust `stable-x86_64-pc-windows-gnu` 工具链执行（23/23），`target/` 不提交、`Cargo.lock` 已提交；未构建 SBF `.so`、未部署。
- 未修改 `NexusGenesis`（其工作区原有未提交文件/敏感文件未被触碰或 `git add`）。
- P2 文档治理已完成主体（五级口径映射、旧承诺归档/清理、模块-源码-测试映射、未闭环差距记录）；`SECURITY_INVARIANTS.md` 正文旧三级标签的逐条替换为可选后续事项。

## 5. 风险等级汇总

- **阻断生产的主要未解决项**：R-P1-1（父进程失陷无真实 KMS/HSM 部署）、R-P1-4-SOL（Solana Program 仅有源码/单元测试，未 runtime 验证与部署）、R-P1-5-ANCHOR（锚定密钥托管/链上部署与运维监控）、R-P1-5-REVOKE 的真实 Redis 集群集成/真实 HTTP-mTLS 网关（任务 15 仅提供可插拔 provider 接口）/分布式限流（任务 16 仅单进程）/HSM-KMS 自动密钥轮换/审批人密钥托管与审批 UI（任务 9/10/12~17 已实现协议、SQLite/Redis Lua、legacy opt-in、transport 接口、单进程限流与轮换重叠及本地测试）、R-P0-3 的真实 Redis 集成与故障切换验证（任务 8 仅完成适配器 + mock Redis 测试）、R-P1-2 的链上 PQC 验签/受信 registry 去信任化/旧合约实例迁移与 MCP-JS 引擎根绑定接线（任务 19 已在合约提供强制绑定与级联并本地测试）、外部独立评审未完成（local legacy 单控已于任务 14 改为显式 opt-in 默认关闭）。Solidity 白名单验证、29 个基线失败、同机多进程共享账本、ChainConnection 链上审计接线、生产审计配置 preflight、方案 B 根身份记录/独立注册表、任务 19 SmartAccount 强制根绑定+运行时/物化级联（本地 Contract 14 + chain-eth E2E 3）、Solana Program/PDA 源码、外部 KMS/HSM 适配器（mock）、跨主机 Redis 账本适配器（mock）、MCP 刹车认证/二次审批、local legacy 显式 opt-in、transport 鉴权接口、单进程限流/密钥轮换重叠与冷却结束成功集成测试（本地）以及 SQLite/Redis nonce 存储适配器（本地 Lua VM/模拟器）均已关闭/缓解到当前本地测试口径；旧合约实例与未接线路径仍为 legacy，Solana 链上防线需部署后才生效，KMS/Redis/多实例审批需真实基础设施集成验证后才生效。
- **CI 工具链（任务 11）**：`.github/workflows/ci.yml` 已固定 Foundry v1.11.0 + solc 0.8.24、Node 22.x/24.x、Rust 1.101.0 + `cargo test --locked`，加入 `security/**` 触发与全量 `npm test`，并由 `test/ci-toolchain-pins.test.js` 防回退；本地基线（Node 881 / Solidity 122 / Rust 23）已复验，但**本轮未实际触发 GitHub Actions**，runner 工具链拉取、Linux 下 Solana crate 编译与 Node 22.x 全量回归仍需首次真实 CI 运行确认。
- **可进入受控测试网验证的前提**：CI 重建合约并全绿；开启审计落盘与锚定；账本使用共享后端；完成外部独立安全评审。
- 结论：当前状态为 **Node 侧多项修复已实现并通过本地攻击测试**，**不是** `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
