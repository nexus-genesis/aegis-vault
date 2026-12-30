# EVM / Solana 安全约束矩阵（P1-4）

> 日期：2026-12-30
> 结论：两条链的保护等级**不同**，对外必须明确区分，不能把 Solana 的链下约束描述成链上强制。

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
| 根身份 PQC→地址绑定 | 链下声明 + owner 登记，无链上证明（P1-2） | 链下声明，无链上注册表（P1-2） |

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

// aegis-chain-sol
{
  chain: 'sol',
  enforcementLevel: 'off-chain-soft',
  onChainHardLimits: false,
  onChainWhitelist: false,
  onChainReplayProtection: false
}
```

## 3. Solana 后续可行方向（仅评估，本轮不实现）

- Program-owned PDA 作为会话/预算状态账户，由 Program 在指令执行前检查 `maxPerTx`、滚动窗口、白名单与 nonce；
- 使用 SPL Token delegate/approve 加额度上限，但 delegate 仅能控制额度，无法表达复合白名单/时间窗口；
- 在 Program/PDA 落地前，Solana 的所有额度/白名单/防重放约束必须被清楚标注为**链下软约束**；若链下服务被攻陷，Solana 路径没有最后一道链上强制层。
