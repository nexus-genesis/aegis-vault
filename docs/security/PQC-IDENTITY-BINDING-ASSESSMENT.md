# PQC 根身份与链上地址绑定评估（P1-2）

> 日期：2026-12-30（任务 4 更新：方案 B 已落地实现与测试）
> 范围：`aegis-vault`；评估阶段不改变链上协议、密钥格式或地址派生。任务 4 按方案 B 新增**独立** `RootIdentityRegistry` 与链下记录签名/验签，**不修改 `SmartAccount` ABI/存储/验签**。
> 关联文档：`SECURITY_INVARIANTS.md` §3.0、`docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md`、`docs/2026-12-04-pqc-scheme-hardening-log.md`、`docs/SPEND-MANDATE-SPEC.md`

## 1. 现状（源码事实）

| 层 | 现状 |
|---|---|
| 根身份 | Agent 持有 ML-DSA（PQC）密钥对；链地址由 PQC 私钥经域分离派生（ETH：secp256k1；Solana：ed25519） |
| EVM SmartAccount | `contracts/solidity/src/SmartAccount.sol` 使用 `ecrecover`（secp256k1）验证会话签名；会话记录 `agentEvmAddress`。合约不会验证该地址是否由某个 PQC 根公钥派生 |
| EVM 治理 | `registerSession` / `revokeSession` 由 owner/emergency key 管理；存在会话级撤销，不存在“根身份注册、轮换、全局撤销”记录 |
| Solana | `aegis-chain-sol` 只有密钥派生与 ed25519 sign/verify；无链上 Program/PDA 策略或根身份注册表 |
| 链下 | PQC 验签在链下由 SDK 完成；链上只信任 owner 登记的 secp256k1 地址（见 `SPEND-MANDATE-SPEC.md` 的说明：链上和 spec 均不证明地址由 PQC 根派生） |

## 2. 安全边界结论

1. **“拥有后量子身份” ≠ “链上交易获得后量子安全”。**
   - EVM 链上签名仍是 secp256k1（ECDSA），链上验签仍是 `ecrecover`；ML-DSA 只保护链下根身份/签名封装，未进入链上验证。
   - 量子攻击者若能伪造 secp256k1 签名，链上 SmartAccount 仍会接受，直到链上验签算法迁移。
2. **当前缺少可验证的根→链地址绑定记录。** 任意能控制 owner 权限的主体都可以把一个任意 EVM 地址注册为 session agent；链上无法区分“PQC 根派生的地址”和“任意 ECDSA 地址”。
3. **轮换/撤销不完整。**
   - EVM 会话可撤销，但根身份轮换没有标准记录，旧派生地址不会被全局标记为失效。
   - Solana 没有链上撤销/注册表，撤销只能依赖链下状态或调用方自觉执行。
4. **因此不得对外宣称**：
   - “ML-DSA 身份已为 EVM 交易提供后量子保护”；
   - “链上可验证该地址来自 PQC 根”；
   - “根身份可链上轮换/撤销”（当前不存在该机制）。

## 3. 技术方案与兼容性评估（不在本轮实施）

### 方案 A：维持现状（链下 PQC 根 + 链上 ECDSA 锚）

- 优点：零协议改动，兼容现有已部署合约、密钥格式、会话流程。
- 缺点：根→地址绑定只能靠链下声明；链上不验证 PQC；根轮换/撤销无链上记录。
- 结论：作为**短期默认**，但必须把上述边界写进所有对外安全说明。

### 方案 B：根身份注册记录（推荐作为下一阶段）

新增**独立**的根身份绑定清单/注册表，不改变 SmartAccount 存储布局与签名算法：

```
RootIdentityRecord {
  rootId: hash(pqcPublicKey || schemeId || schemeVersion)
  pqcPublicKey / scheme
  derivationVersion        // 例如 v1 / v2，绑定到具体派生函数
  addresses: { eth, sol }
  issuedAt, expiresAt
  supersedes (optional)
  revokedAt (optional)
  rootSignature            // 用 PQC 根私钥签上述字段
  registrySignature?       // 可选：链下 registry 背书
}
```

- 链下：SDK / MCP 在注册会话前要求提供已签名的 `RootIdentityRecord`，验证根签名、scheme、derivationVersion 与派生地址一致。
- 链上（可选，分步）：
  1. 先只把记录哈希锚定到 `AuditAnchor` 类合约/事件，不改变 `SmartAccount` 校验；
  2. 如需强制，再由 owner 将 `agentEvmAddress` 注册为与 record 中 eth 地址一致（新增一个可选注册入口，不改现有 `registerSession` 语义）。
- 兼容性：
  - 现有 `registerSession` 调用方不变；新校验作为可选增强，旧会话继续可按旧规则工作（逐步迁移）。
  - ABI 与存储布局不变；需要新增离线清单格式与校验工具。
  - 派生函数已有 v1 golden 快照（见 2026-12-04 日志）；引入 `derivationVersion` 可避免升级派生算法导致地址漂移。

### 方案 C：链上 ML-DSA 验签

- 已评估：纯 Solidity ML-DSA-44 验签约 1.2M–9.7M gas/次，且需处理 1,312B 公钥/2,420B 签名；当前不建议主网部署（详见 `docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md`）。
- 仅在 L2/低频高价值场景或未来 precompile（EIP-8051/8355 等）可用后重新评估。

## 4. 根身份轮换与撤销流程（下一阶段建议）

1. **注册**：根身份生成 `RootIdentityRecord`，由 PQC 根私钥签名；SDK 校验后才允许派生链地址并注册 session。
2. **轮换**：生成新根记录（新 `rootId`、`supersedes = oldRootId`），新记录签发后启用新派生地址；owner 在新会话中使用新 `agentEvmAddress`。
3. **撤销**：将旧记录 `revokedAt` 置位并广播/锚定；在 EVM 上调用 `revokeSession`（若已存在会话）；Solana 需链下 registry 或未来 Program 检查。
4. **校验**：链下验证 `rootSignature`、`derivationVersion`、地址派生一致性、`revokedAt` 为空、`expiresAt` 未过；EVM 链上仍只验证 `agentEvmAddress`，直到方案 C 落地。

## 5. 方案 B 落地实现（任务 4，2026-12-30）

### 5.1 文件与入口

| 层 | 文件 | 职责 |
|---|---|---|
| 独立链上注册表 | `contracts/solidity/src/RootIdentityRegistry.sol` | `registryKey`（部署者）唯一可写；`registerRootIdentity` / `rotateRootIdentity` / `revokeRootIdentity`；`isRootActive` 检查存在、未撤销、未轮换、时间窗（`block.timestamp` 在 `[issuedAt, expiresAt]`）；`getRoot` 读取记录；事件 `RootRegistered` / `RootRotated` / `RootRevoked` |
| 合约测试 | `contracts/solidity/test/RootIdentityRegistry.t.sol` | 11 个用例：权限、参数校验、注册/读取、重复拒绝、轮换（旧 `supersededBy=new`、新 `supersedes=old`）、非法轮换、撤销与重复撤销、已撤销不可轮换、时间窗、未知根 |
| 链下记录与验签 | `packages/chain-eth/src/root-identity.js` | `computeRootId`、`canonicalRootIdentityPayload`、`hashRootIdentityRecord`、`createRootIdentityRecord`（ML-DSA 签名）、`verifyRootIdentityRecord`（异步验签 + 时间窗 + rootId 校验）、`verifyRootIdentityForAddress`（会话地址一致校验）、`rootIdentityToRegistryArgs` |
| 链下测试 | `packages/chain-eth/test/security-root-identity.test.js` | 5 个用例：生成/验证/派生地址一致；篡改 `ethAddress`/`expiresAt`/`derivationVersion`/`rootSignature`/`pqcPublicKey` 被检测；过期/未生效与 `checkTime:false`；`supersedes` 纳入签名与 `recordHash`；registry 参数与零值 `solAddress` 确定性 |

### 5.2 记录格式与哈希

- `rootId = keccak256("aegis-root-identity|" + scheme + "|" + schemeVersion + "|" || pqcPublicKey)`；`scheme = ml-dsa-44`，`schemeVersion = 1`，`derivationVersion = 1`。
- 被签名的载荷是显式字段白名单的规范化 JSON（键排序）：`derivationVersion`、`ethAddress`、`expiresAt`、`issuedAt`、`pqcPublicKey`、`rootId`、`scheme`、`schemeVersion`、`solAddress`、`supersedes`。
- `recordHash = keccak256(规范化载荷)`；链上只存该承诺与 `ethAddress/solAddress/derivationVersion/issuedAt/expiresAt/supersedes/supersededBy/revokedAt` 等状态字段，完整记录留在链下/审计日志。
- 链下 `verifyRootIdentityRecord` 校验字段合法、`rootId` 与 PQC 公钥/scheme 一致、ML-DSA 签名有效、时间窗口（默认开启）；`verifyRootIdentityForAddress` 额外要求记录 `ethAddress` 等于会话 `agentEvmAddress`。

### 5.3 诚实边界（不得过度宣称）

1. **链上不验证 ML-DSA 签名**：`RootIdentityRegistry` 只验证字段一致性与状态机，写入权限由 `registryKey`（部署者/受控管理员）单点信任保证；链下 SDK 必须先用 `verifyRootIdentityRecord` 验证根签名再提交。因此该注册表是“受信管理员维护的清单 + 链下 PQC 签名 attestation”，不是 trustless 的链上 PQC 验签。
2. **不证明地址由 PQC 公钥确定性派生**：现有 ETH 派生 `deriveEthWalletFromPQC` 以 PQC 私钥哈希为种子，公钥无法反推地址；记录证明的是“持有 PQC 根私钥者对某地址的签名声明”，链下可验签，但不能从公钥独立重算地址。
3. **`SmartAccount` 强制绑定（任务 19）**：`SmartAccount.bindRootRegistry(registry)`（owner、一次性不可更换）后，legacy `registerSession` 被禁用（`RootBindingRequired`），必须通过 `registerRootBoundSession(SessionRegistration,rootId)` 注册，要求 `registry.isRootActive(rootId)` 且 `record.ethAddress == agentEvmAddress`；`executeFromAgent` 每次实时校验根 active/地址一致（撤销/轮换/过期立即 `RootBindingInactive`，`sessionMaxLoss=0`）。**诚实边界**：未调用 `bindRootRegistry` 的既有部署仍为 legacy/unbound（需部署新实例/迁移）；绑定后既有未绑定根会话按 `RootBindingRequired` fail-closed；JS 模拟引擎与 MCP `smart_account_setup` 默认部署路径尚未接入；协议/ABI/存储变更需独立安全评审与真实测试网验证。
4. **撤销粒度（任务 19 后）**：`revokeRootIdentity` 使 `isRootActive=false` 后，绑定 registry 的 `SmartAccount.executeFromAgent` 立即拒绝该根下会话（运行时级联）；`cascadeRootRevocation(rootId)`（permissionless，仅根 inactive 可调用、幂等）及分页版可遍历 `_rootSessions[rootId]` 物化 `sessions[].revoked=true` 并 emit `SessionRevoked`/`RootRevocationCascaded`。物化状态需要有人调用该函数，但未物化前执行路径已拒绝；`sessionMaxLoss` 返回 0。
5. Solana 地址当前仅作为记录字段声明并写入注册表，Solana 链上 Program/PDA 强制约束仍未实现；任务 19 根绑定/级联仅覆盖 EVM `SmartAccount`。

## 6. 结论与状态

| 项 | 状态 |
|---|---|
| 链下 PQC 根身份 + 域分离派生 | IMPLEMENTED |
| EVM SmartAccount secp256k1 验签与会话撤销 | IMPLEMENTED / TESTED（合约测试需 Foundry） |
| 根身份注册记录（链下 PQC 签名可验 + 链上 commitment 清单） | IMPLEMENTED / TESTED（本地 Node 5 + Solidity 11） |
| 根身份轮换/撤销（链上状态机 + 链下签名记录） | IMPLEMENTED / TESTED（本地 Solidity 11） |
| 链上 PQC 验签 | NOT IMPLEMENTED（已评估暂不部署） |
| SmartAccount 强制 session 地址 == 根记录 ethAddress（任务 19，`bindRootRegistry` 后） | IMPLEMENTED / TESTED（本地 Solidity 14 + chain-eth 本地链 E2E 3；未绑定 registry 的旧部署仍 legacy 需迁移） |
| 根撤销/轮换/过期级联（任务 19：实时拒绝 + `cascadeRootRevocation`/分页物化） | IMPLEMENTED / TESTED（本地）；物化需有人调用 permissionless 级联，执行路径已实时拒绝 |
| Solana 链上 Program/PDA 约束 | NOT IMPLEMENTED（仅有链下 ed25519 源码） |

**结论**：方案 B 的独立注册表、链下 ML-DSA 记录签名/验签、注册/轮换/撤销状态机已实现并通过本地测试；任务 19 起 `SmartAccount` 可通过 `bindRootRegistry` 强制根绑定会话并在 `executeFromAgent` 实时校验根 active（撤销/轮换/过期即时拒绝），`cascadeRootRevocation`/分页版可物化撤销，`ChainConnection` 与 `DeploySmartAccount.s.sol` 已接线。仍未完成：链上 PQC 验签、受信 admin 去信任化、旧部署迁移、JS 模拟引擎/MCP 默认部署路径根绑定接线、Solana 链上约束；协议/ABI/存储变更需独立安全评审与真实测试网验证。最高状态为 `TESTED`（本地），不是 `SECURITY-REVIEWED` 或 `PRODUCTION-READY`。
