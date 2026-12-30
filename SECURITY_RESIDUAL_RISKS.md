# SECURITY_RESIDUAL_RISKS — 安全整改残余风险与未解决项

> 日期：2026-12-30
> 分支：`security/p0-remediation`（本地提交，未推送）
> 范围：`aegis-vault`（`NexusGenesis` 不修改）
> 说明：本清单只记录**修复后仍存在**的风险、环境缺口与未实现能力，不把 `IMPLEMENTED/TESTED` 表述为 `PRODUCTION-READY`。

## 1. 高风险 / 未解决

| ID | 残余风险 | 影响 | 当前状态 | 补偿控制 / 下一步 |
|---|---|---|---|---|
| R-P1-1 | Signer Worker 无法抵御“父进程完全失陷” | 攻击者控制父进程时持有 envelope+password，可离线解密或驱动签名；KMS/HSM 未实现 | **NOT ADDRESSED**（已在代码/模型/报告如实标注） | 生产敏感密钥应托管于 KMS/HSM/独立硬件签名器；本轮仅做脱敏、错误回显修复、孤儿进程清理和诚实威胁模型 |
| R-P1-2 | PQC 根身份未在链上注册/轮换/全局撤销；链上只认 secp256k1 `ecrecover` | 无法在链上证明 PQC 根派生或吊销根身份 | **SPECIFIED/评估**，未改协议 | 按评估方案 B 设计 `RootIdentityRecord`（PQC 公钥、derivationVersion、地址、有效期、supersedes、撤销、PQC 根签名）；需协议评审后再实现 |
| R-P1-3-SOL | Solidity 白名单 fail-closed 改动未编译、未测试 | 若合约编译失败或语义与 JS 不一致，链上可能出现错误拒绝/放行 | **IMPLEMENTED，未 TESTED**（本机无 `forge`） | 必须在 CI 或安装 Foundry 后执行 `forge build --use 0.8.24 && forge test`，并补充空数组/`"*"`/地址哨兵用例；在验证前不得部署该合约版本 |
| R-P1-4-SOL | Solana 路径仍为链下软约束，无 Program/PDA 链上额度/白名单/replay 保护 | 链下服务失陷时 Solana 路径无最后一道链上防线 | **未解决**（已通过 `CHAIN_SECURITY_MODEL` 明示） | 仅将 Solana 用于低风险/限额场景；规划 Program/PDA 级硬约束；UI/SDK 必须读取模型标签，不得称其与 EVM 等价 |

## 2. 中风险 / 条件性风险

| ID | 残余风险 | 影响 | 当前状态 | 补偿控制 / 下一步 |
|---|---|---|---|---|
| R-ENV-1 | 基线已有的 29 个失败来自陈旧 `SmartAccount.json` artifact（`chain-eth` 8 + `mcp-server` 21） | 本机无法证明依赖合约执行的端到端路径全部绿；Solidity 94 个 `test*` 未执行 | 基线环境缺口，无新增失败 | CI 需先 `forge build` 再跑 Node/Solidity 测试；补齐 Foundry 后复跑并更新基线 |
| R-ENV-2 | 仓库无覆盖率配置（无 c8/nyc） | 无法量化攻击路径覆盖率 | 度量缺口 | 引入覆盖率工具并把关键不变量/攻击测试纳入门禁 |
| R-P0-1 | AP2 授权快照本身不含订单明细 | 两条明细只要合计等于授权金额，无法证明逐条明细与原订单一致（仅保证“合计不超授权”） | 已知边界（测试覆盖合计校验） | 授权快照需包含订单明细摘要/订单 ID；自定义 `specVersion` 序列化器需自行承担等价字段绑定义务 |
| R-P0-2 | 自定义/非标准序列化器形状未强制覆盖 | 自定义序列化器若产生非标准 `checkout`/`payment_mandate` 形状，内置字段绑定无法覆盖 | 已限定内置 `ap2-v0.2` 完整绑定 | 对外部序列化器要求等价字段校验或拒绝；补充 schema 白名单 |
| R-P0-3 | 文件账本仅单写者参考实现；跨进程并发锁未提供 | 多实例共享同一账本文件可能发生并发预算竞态 | 代码已注明，接口 async 便于替换 | 生产必须接入 Redis/DB/事务存储适配器（原子预占/结算）；内存/文件账本仅单实例或测试使用 |
| R-P1-3-CFG | `guardrail-x402` 未配置白名单在非 `NODE_ENV=production` 下保持 legacy 放行 | 部署方忘记配置且未设生产环境变量时白名单不生效 | 兼容性选择 | 生产部署强制 `NODE_ENV=production` 或显式 `requireScoping:true`；发布检查清单加入该项；长期考虑默认拒绝破坏性升级 |
| R-P1-3-SENTINEL | Solidity 地址哨兵使用 `address(1)` | 若真实白名单包含 `address(1)` 会出现额外放行 | 已知保留值，需文档/迁移约束 | 迁移时禁止真实收款人使用 `address(1)`；CI 加入守卫测试 |
| R-P1-5-LOCK | 多实例写锁依赖共享文件系统原子 `mkdir` | NFS/弱一致存储或高并发下可能锁失效/吞吐不足；锁超时 10s、陈旧锁 30s 回收 | 参考实现，非分布式锁 | 生产改用集中式 append-only 存储（DB/日志服务）适配器；对锁超时/陈旧锁设置告警 |
| R-P1-5-CHECKPOINT | 本地 `.checkpoint` 与审计文件同目录 | 拥有目录写权限的攻击者可同时删除/篡改二者，从而规避本地截断检测 | 本地辅助检测 | 必须显式开启 `AuditAnchor.sol` 外部锚定，或集中收集器持久化游标（`stale` 检测）；`strictTail` 在关闭轮转/完整保留时启用 |
| R-P1-5-ANCHOR | 链上锚定服务默认关闭；`anchoringKey` 托管需与 relayer 隔离 | 未开启则链上无锚；攻陷 server 可重写并再锚 | 代码已实现 gate/拒绝坏链/重启对齐，但未部署 | 生产开启 `AUDIT_ANCHOR_INTERVAL_MS` 与独立 `AUDIT_ANCHOR_CONTRACT`；审计锚定密钥单独托管/权限隔离；定期复核 `verifyAuditAgainstAnchors` |
| R-P1-5-DURABLE | `AUDIT_REQUIRE_DURABLE=1` 默认关闭；未设 `AUDIT_LOG_FILE` 时仍只写内存+stderr | 生产若未配置，进程崩溃可能丢失审计且关键操作仍放行 | 向后兼容默认 | 生产部署强制 `AUDIT_LOG_FILE` + `AUDIT_REQUIRE_DURABLE=1`，并纳入发布 preflight/健康检查 |
| R-P1-5-REVOKE | `mcp-server` 未暴露 revoke/freeze MCP 工具；`ChainConnection` 链上广播路径尚未接审计 sink | 内存 `SmartAccount` 已 fail-closed 审计，但链上实际广播的撤销/冻结未自动入审计 | 部分实现 | 统一 `ChainConnection` 与 `audit-log` 接线；所有特权操作入口强制先审计后广播（或同事务 outbox） |
| R-P1-5-CPFAIL | `AUDIT_CHECKPOINT_WRITE_FAILED` 时事件已追加成功 | 调用方收到审计错误但事件已持久化，可能重试产生重复 | 错误详情带 `persisted:true`，可用显式 `eventId` 幂等 | 调用方使用稳定 `eventId` 并处理 `AUDIT_DUPLICATE_EVENT`；考虑将 checkpoint 与审计追加纳入同一原子事务/外部存储 |

## 3. 文档治理 / 流程缺口（P2）

| ID | 缺口 | 影响 | 下一步 |
|---|---|---|---|
| R-P2-1 | 现有文档混用三级与五级状态体系 | 读者可能把 `Implemented` 误读为生产可用 | **本轮主体已处理**：`SECURITY_INVARIANTS.md` 增设五级口径与旧三级映射；README/STATUS 明示最高仅 TESTED；后续可选逐条改写正文旧标签 |
| R-P2-2 | `SECURITY_INVARIANTS.md` 与实现/测试映射需持续维护 | 不变量与测试/源码映射可能漂移 | **本轮已补**：映射表增补 P1-5/审计钩子测试、P1-1 已知风险、P1-3 白名单语义；明确 Solidity 未验证与 29 基线失败；后续随代码变更维护 |
| R-P2-3 | `SECURITY_GAP_ANALYSIS.md`、`SECURITY_AUDIT.md` 等历史文档未同步本轮整改结论 | 历史缺口描述与现状不一致 | **本轮已处理**：`SECURITY_AUDIT.md` 归档标注、`SECURITY.md` 顶部历史范围提示并标注过时承诺、`SECURITY_GAP_ANALYSIS.md` 增补 P1-5 与 GAP-003/004、更新测试计数 |

## 4. 明确未做的事（边界确认）

- 未执行真实链上支付、资金转移、合约部署。
- 未推送任何远程分支，未合并/提交 `main`。
- 未安装 Foundry，未执行 Solidity 合约测试（94 个 `test*` 仍为环境缺口）。
- 未修改 `NexusGenesis`（其工作区原有未提交文件/敏感文件未被触碰或 `git add`）。
- P2 文档治理已完成主体（五级口径映射、旧承诺归档/清理、模块-源码-测试映射、未闭环差距记录）；`SECURITY_INVARIANTS.md` 正文旧三级标签的逐条替换为可选后续事项。

## 5. 风险等级汇总

- **阻断生产的主要未解决项**：R-P1-1（父进程失陷无 KMS）、R-P1-3-SOL（Solidity 未验证）、R-P1-4-SOL（Solana 无链上强制）、R-ENV-1（29 个基线失败与 94 个 Solidity 测试未执行）、R-P1-5-DURABLE/ANCHOR（审计持久化与外部锚定需生产配置）。
- **可进入受控测试网验证的前提**：CI 重建合约并全绿；开启审计落盘与锚定；账本使用共享后端；完成外部独立安全评审。
- 结论：当前状态为 **Node 侧多项修复已实现并通过本地攻击测试**，**不是** `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
