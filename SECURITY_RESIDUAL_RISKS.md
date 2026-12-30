# SECURITY_RESIDUAL_RISKS — 安全整改残余风险与未解决项

> 日期：2026-12-30
> 分支：`security/p0-remediation`（任务 3~11 已推送 `origin/security/p0-remediation`；任务 12/13 为本地提交）
> 范围：`aegis-vault`（`NexusGenesis` 不修改）
> 说明：本清单只记录**修复后仍存在**的风险、环境缺口与未实现能力，不把 `IMPLEMENTED/TESTED` 表述为 `PRODUCTION-READY`。

## 1. 高风险 / 未解决

| ID | 残余风险 | 影响 | 当前状态 | 补偿控制 / 下一步 |
|---|---|---|---|---|
| R-P1-1 | 本地 `spawnSigner` 无法抵御“父进程完全失陷”；任务 7 已提供外部 KMS/HSM 签名适配器（`external-signer.js` / HTTP provider，无 envelope/password/私钥入进程，本地验签 fail-closed），但仅 mock 测试，未接真实 KMS/HSM | 本地路径：父进程持有 envelope+password 可离线解密/驱动签名；外部路径：若父进程持有有效 provider 凭据，仍可在 provider 策略范围内请求签名（依赖 provider IAM/密钥策略/审批/限流） | **本地路径 NOT ADDRESSED；外部适配器 IMPLEMENTED + TESTED（mock）**；R-P1-1 仍打开 | 生产迁移到真实 KMS/HSM/PKCS#11：配置最小权限 IAM/密钥策略、TLS/mTLS、短时凭据轮换、独立审批/限流、监控审计与故障演练；对外不得把 mock 测试表述为已解决父进程失陷 |
| R-P1-2 | 方案 B 已实现独立 `RootIdentityRegistry`（注册/轮换/撤销）与链下 ML-DSA 记录签名/验签；但链上不验证 ML-DSA、写入依赖受信 `registryKey`、不证明 ETH 地址由 PQC 公钥确定性派生、`SmartAccount` 未强制 session 地址等于记录地址、根撤销不自动撤销已注册会话；链上仍只认 secp256k1 `ecrecover` | 链上 registry 是受信管理员清单 + 链下签名声明，不是 trustless 链上 PQC 验签；仍无法在链上证明 PQC 派生 | **IMPLEMENTED + TESTED（方案 B，有限范围）**；链上 PQC 验签仍 **NOT IMPLEMENTED** | 链下服务注册 session 前调用 `verifyRootIdentityRecord`/`verifyRootIdentityForAddress` 并拒绝无效记录；将 `recordHash` 锚定到 `AuditAnchor`；按需引入 registry 多签/治理；如需强制绑定或链上 ML-DSA 验签，需协议变更确认与独立评审；根撤销同时调用 `revokeSession` |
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
| R-P1-5-REVOKE | 任务 6 已暴露 `smart_account_revoke_session` / `smart_account_freeze` / `smart_account_unfreeze`（复用已注入审计的 `ChainConnection`，广播前 `assertAuditWritable` + 角色签名地址校验 + 完成/失败审计）；任务 9 新增调用方 `callerToken` 认证 + 独立审批人单次 EIP-191 签名二次审批（绑定 action/accountId/contractAddress/actor/sessionId/nonce/expiresAt，TTL 上限，防重放，审批人不得等于 owner/emergency，生产 preflight 缺配置拒绝启动）；任务 10 补齐 `pause`/`resume`/`emergency_reduce_limit` 工具入口（同一认证/审批/审计包装，reduce 审批绑定 sessionId+maxPerTx/maxDaily params；resume 成功受合约 1h 冷却）；任务 12 新增 `MCP_BRAKE_NONCE_STORE_FILE` SQLite 同机持久化/共享 nonce 存储；任务 13 新增 `MCP_BRAKE_NONCE_STORE_REDIS_URL` 跨主机 Redis Lua（单 key ZSET 原子唯一消费 + 过期清理 + 键 TTL + fail-closed；生产严格 preflight 要求 file/redis URL 恰好配置其一） | MCP server 仍是受信运维通道：仅在已配置保护 env / 非 local / 生产严格模式强制认证+审批，`CHAIN_PROFILE=local` 且未配置保护 env 时保留 legacy 单控开发路径（任务 14 待改为显式 opt-in）；任务 13 的 Redis 适配器仅用本地 Lua VM（fengari）+ 内存 Redis 命中命令模拟器验证脚本语义，并用真实 ioredis 连接不可达地址验证 fail-closed，**未连接真实 Redis 服务/集群**做持久化（AOF/RDB）、主从切换与监控演练；SQLite 文件不在弱一致网络文件系统上部署；callerToken 经工具参数传递（stdio 无 header；HTTP/网关应改用 mTLS/transport 鉴权，避免长期 token 进入模型上下文）；审批人密钥托管/审批 UI/轮换/速率限制未部署；resume 冷却结束成功路径需真实时间推进集成测试 | **工具入口 + 认证/二次审批协议 + SQLite/Redis nonce 适配器 IMPLEMENTED + TESTED（本地）**（`mcp-smart-account-brakes.test.js` 7 + `mcp-brake-approval.test.js` 11 + `mcp-brake-nonce-redis.test.js` 4）；真实 Redis 集群集成、transport 鉴权与审批运维未完成 | 在真实 Redis（托管/哨兵/集群）上演练 nonce 存储持久化、主从切换、网络超时/重连与监控告警（跨主机可选用 `MCP_BRAKE_NONCE_STORE_REDIS_URL`，同机可用 `MCP_BRAKE_NONCE_STORE_FILE`）；在 MCP 认证/HTTP 网关层强制 caller 身份并限制速率；独立托管审批人密钥并建立审批/轮换/告警流程；后续将 local legacy 单控改为显式 opt-in；保持非 local profile 拒绝工具参数私钥；为 pause/resume/reduce 补充真实时间推进/冷却结束后的成功路径集成测试 |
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
- 未全局安装 Foundry/solc；本轮使用临时下载的 Foundry v1.11.0 与 gitignored `contracts/solidity/bin/solc-0.8.24.exe` 执行 108/108 合约测试；CI 需固定版本并重建 artifact。
- 未全局安装 Solana/Anchor CLI；任务 5 的 Rust 测试使用临时目录 MSYS2 MinGW-w64 gcc 与 Rust `stable-x86_64-pc-windows-gnu` 工具链执行（23/23），`target/` 不提交、`Cargo.lock` 已提交；未构建 SBF `.so`、未部署。
- 未修改 `NexusGenesis`（其工作区原有未提交文件/敏感文件未被触碰或 `git add`）。
- P2 文档治理已完成主体（五级口径映射、旧承诺归档/清理、模块-源码-测试映射、未闭环差距记录）；`SECURITY_INVARIANTS.md` 正文旧三级标签的逐条替换为可选后续事项。

## 5. 风险等级汇总

- **阻断生产的主要未解决项**：R-P1-1（父进程失陷无真实 KMS/HSM 部署）、R-P1-4-SOL（Solana Program 仅有源码/单元测试，未 runtime 验证与部署）、R-P1-5-ANCHOR（锚定密钥托管/链上部署与运维监控）、R-P1-5-REVOKE 的真实 Redis 集群集成/transport 鉴权/审批限流与密钥轮换/审批人密钥托管与审批 UI（任务 9/10/12/13 已实现协议、SQLite 与 Redis Lua 适配器及本地测试）、R-P0-3 的真实 Redis 集成与故障切换验证（任务 8 仅完成适配器 + mock Redis 测试）、R-P1-2 的链上 PQC 验签/受信 registry 去信任化与 SmartAccount 强制绑定、本地 local legacy 单控改为显式 opt-in、外部独立评审未完成。Solidity 白名单验证、29 个基线失败、同机多进程共享账本、ChainConnection 链上审计接线、生产审计配置 preflight、方案 B 根身份记录/独立注册表（有限范围）、Solana Program/PDA 源码、外部 KMS/HSM 适配器（mock）、跨主机 Redis 账本适配器（mock）、MCP 刹车认证/二次审批（本地）以及 SQLite/Redis nonce 存储适配器（本地 Lua VM/模拟器）均已关闭/缓解到当前本地测试口径；Solana 链上防线需部署后才生效，KMS/Redis/多实例审批需真实基础设施集成验证后才生效。
- **CI 工具链（任务 11）**：`.github/workflows/ci.yml` 已固定 Foundry v1.11.0 + solc 0.8.24、Node 22.x/24.x、Rust 1.101.0 + `cargo test --locked`，加入 `security/**` 触发与全量 `npm test`，并由 `test/ci-toolchain-pins.test.js` 防回退；本地基线（Node 873 / Solidity 108 / Rust 23）已复验，但**本轮未实际触发 GitHub Actions**，runner 工具链拉取、Linux 下 Solana crate 编译与 Node 22.x 全量回归仍需首次真实 CI 运行确认。
- **可进入受控测试网验证的前提**：CI 重建合约并全绿；开启审计落盘与锚定；账本使用共享后端；完成外部独立安全评审。
- 结论：当前状态为 **Node 侧多项修复已实现并通过本地攻击测试**，**不是** `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
