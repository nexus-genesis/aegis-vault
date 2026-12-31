# EVM / Solana 安全约束矩阵（P1-4）

> 日期：2026-12-30（任务 5 更新：Solana Program/PDA 源码已实现并通过 Rust 单元测试；未在 Solana runtime 端到端验证、未部署）
> 结论：两条链的**当前可依赖保护等级不同**，对外必须明确区分，不能把 Solana 的链下约束或未部署的 Program 源码描述成已生效的链上强制。

## 1. 约束对比

| 约束 | EVM（`aegis-chain-eth` + `SmartAccount.sol`） | Solana（`aegis-chain-sol`） |
|---|---|---|
| 密钥派生（PQC → 链密钥） | 有（secp256k1，域分离） | 有（ed25519，域分离） |
| 消息签名/验签 | 有（EIP-712 + EIP-191） | 有（ed25519） |
| 单笔上限 `maxPerTx` | **链上硬强制**（SmartAccount） | **链下软约束**（调用方/guardrail 必须执行） |
| 滚动日累计 `maxDaily` | **链上硬强制**（bucket ring） | **链下软约束** |
| 会话过期 `expiresAt` | **链上硬强制** | **链下软约束** |
| 白名单（chain/asset/contract/method/recipient） | **链上硬强制**，空=拒绝，`*`=显式开放 | **链下软约束**（无 Program/PDA 校验） |
| Nonce 防重放 | **链上硬强制** | **链下软约束**（仅 ed25519 签名，无链上 nonce 状态） |
| 自我提权（改额度/加 owner/升级） | **链上拒绝**（`SELF_ESCALATION_ACTIONS`） | 不适用/无链上账户策略 |
| 紧急制动（pause/freeze/revoke/reduce） | **链上强制** | 无链上机制（需链下控制） |
| 根身份 PQC→地址绑定 | 链下签名记录 + 独立 `RootIdentityRegistry`（任务 4）；任务 19 `SmartAccount.bindRootRegistry` 后强制 `registerRootBoundSession`（根 active + `record.ethAddress == agentEvmAddress`）、`executeFromAgent` 实时校验根 active、`cascadeRootRevocation`/分页物化撤销（链上不验 ML-DSA、受信 `registryKey`、未绑定 registry 的旧部署仍 legacy） | 链下声明，无 Program 内根身份注册表（P1-2 注册表不覆盖 Solana） |

## 2. 机器可读标记

SDK 导出 `CHAIN_SECURITY_MODEL`，调用方/UI 应据此展示，不得自行夸大：

```js
// aegis-chain-eth
{
  chain: 'eth',
  enforcementLevel: 'on-chain-hard',
  onChainHardLimits: true,
  onChainWhitelist: true,
  onChainReplayProtection: true,
  contract: 'contracts/solidity/src/SmartAccount.sol'
}

// aegis-chain-sol（Program 源码已实现但未部署/未 runtime 验证，标签保持保守）
{
  chain: 'sol',
  enforcementLevel: 'off-chain-soft',
  onChainHardLimits: false,
  onChainWhitelist: false,
  onChainReplayProtection: false,
  programSource: 'contracts/solana/aegis-guard',
  programDeployed: false
}
```

## 3. Solana Program/PDA 实现（任务 5，源码已实现；未部署/未 runtime 验证）

路径：`contracts/solana/aegis-guard/`（Rust，`solana-program = 2.2.1`，`borsh = 1.5`）。

| 项 | 实现 |
|---|---|
| 状态账户 | Program-owned PDA `["session", session_id]`（`SessionState`，512 字节） |
| 资金账户 | PDA token account `["vault", session_id]`，authority = session PDA，由 Program 以 PDA 签名执行 SPL Token CPI |
| 指令 | `InitializeSession`（owner）、`ExecuteTransfer`（agent，校验限额/白名单/过期/nonce 后 SPL transfer）、`RevokeSession`/`FreezeSession`/`ResumeSession`/`OwnerWithdraw`（owner） |
| 链上强制的策略 | `max_per_tx`、`max_daily`（UTC 日桶，`Clock::unix_timestamp / 86400`）、`expires_at`/`issued_at`、`revoked`/`frozen`、`nonce > last_nonce`、白名单（空白名单 fail-closed；`allow_any_recipient=true` 才开放；最多 8 个）、非零金额、溢出检查 |
| 防自我提权 | 仅 owner 可初始化/撤销/冻结/解冻/提取；agent 签名调用管理指令返回 `UnauthorizedOwner`；`owner_withdraw` 允许 owner 在任意状态回收资金 |
| 验证边界 | 链上只验证 session agent 的 ed25519 交易签名，不做 ML-DSA 验签（与 EVM SmartAccount 一致）；根身份绑定仍为链下/独立注册表 |
| 错误码 | `ProgramError::Custom(6000..6016)`：UnauthorizedOwner/UnauthorizedAgent/InvalidConfig/SessionRevoked/SessionFrozen/NotYetValid/SessionExpired/ZeroAmount/ExceedsPerTx/ExceedsDaily/NonceReplay/RecipientNotAllowed/InvalidPda/InvalidTokenAccount/InvalidTokenProgram/NotFrozen/Overflow |

**测试与验证状态（诚实）**：
- Rust 纯逻辑单元测试（`src/policy.rs` + `src/lib.rs`）：**23/23 pass**（`cargo test --target/x86_64-pc-windows-gnu`；策略规则、UTC 日桶、白名单 fail-closed、nonce 重放、权限、溢出、Borsh 编码、PDA 确定性）。
- Program 本身已通过 Rust 编译器编译（`cargo test` 同时编译 `lib` 产物）；**未**构建 SBF `.so`（本机无 `cargo-build-sbf`/Solana CLI），**未**在 `solana-program-test`/validator 上执行端到端 CPI 测试，**未**部署。
- Program ID 当前为占位值 `Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS`，部署前必须替换。

> 因此在 Program 经 Solana runtime 集成测试、审计并部署并由 SDK 强制使用之前，**`aegis-chain-sol` 的 `CHAIN_SECURITY_MODEL` 仍保持 `off-chain-soft`**（`onChainHardLimits/onChainWhitelist/onChainReplayProtection: false`），现有 `security-model.test.js` 继续通过。Solana 路径当前仍必须按链下软约束对待；若链下服务被攻陷，未部署的 Program 不构成最后一道链上防线。

## 4. 后续落地条件（未完成）

- 用 Solana 工具链（`cargo-build-sbf` + `solana-program-test` 或本地 validator）构建并运行端到端测试（初始化 PDA、vault 入金、限额/白名单/nonce/过期/撤销/冻结/提取、CPI 失败回滚）；
- 部署前替换占位 Program ID、固定依赖版本（`Cargo.lock` 已提交）与 CI 流程；
- 独立安全评审与部署后把 `CHAIN_SECURITY_MODEL` 切换为 `on-chain-hard` 并同步 SDK/UI/测试；
- 将 Solana 根身份声明接入注册表（当前 Program 不处理根身份绑定）。
