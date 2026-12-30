# SECURITY_BASELINE — Agent 支付系统安全整改基线

> 日期：2026-12-30
> 仓库：`aegis-vault`（commit `e3525d0`，整改分支 `security/p0-remediation`）
> 范围决定：本轮整改只在 `aegis-vault` 进行；`NexusGenesis` 视为归档旧主线，本轮不修改。
> 本文件记录整改前基线，不包含任何修复结论。

## 1. 环境

| 项 | 值 |
|---|---|
| OS | Windows |
| Node | v24.11.1 |
| npm | 11.6.2 |
| git | 2.52.0.windows.1 |
| Foundry (`forge`) | **未安装（NOT_FOUND）** |
| node_modules | 已存在（两个工作区均已有依赖，本轮未重新安装） |
| 测试命令 | `npm test`（根脚本：`npm run test --workspaces --if-present`） |
| 退出码 | `1`（见 §3 失败项） |
| 工作区状态（测试前/后） | 干净，测试未产生 tracked 文件变更 |

## 2. 仓库结构盘点

`aegis-vault` 根 `package.json`（`aegis-vault@0.1.0`，private）workspaces：`packages/*`、`mcp-server`、`examples`。

| Workspace 目录 | npm 包名 | 版本 | 安全相关职责 |
|---|---|---|---|
| `packages/agent-keys` | `aegis-vault` | 0.8.0 | PQC 密钥、托管、签名子进程 `signer.js` |
| `packages/agent-keys-cli` | `aegis-vault-cli` | 0.2.0 | CLI |
| `packages/agent-keys-mcp` | `aegis-vault-mcp` | 0.2.0 | 本地 MCP |
| `packages/agent-payment-scan` | `aegis-agent-payment-scan` | 0.1.0 | 支付扫描 |
| `packages/agent-sdk` | `aegis-agent-sdk` | 0.6.0 | Agent SDK |
| `packages/chain-adapters` | `aegis-chain-adapters` | 0.5.2 | 链适配层 |
| `packages/chain-eth` | `aegis-chain-eth` | 0.8.0 | EVM SmartAccount、交易授权 |
| `packages/chain-sol` | `aegis-chain-sol` | 0.5.2 | Solana 适配 |
| `packages/guardrail-ap2` | `aegis-guardrail-ap2` | 0.2.0 | AP2 Mandate 构造与协同签名验证 |
| `packages/guardrail-mandate` | `aegis-guardrail-mandate` | 0.1.0 | Spend Mandate |
| `packages/guardrail-x402` | `aegis-guardrail-x402` | 0.2.0 | x402 支付授权、预算预占、快照验证 |
| `packages/registry-8004` | `aegis-erc8004` | 0.2.0 | EIP-8004 注册表客户端 |
| `mcp-server` | `aegis-agent-mcp` | 0.6.0 | MCP 服务、审计链 `audit-log.js`/`audit-anchor.js`、策略引擎、KMS、Remote Signer、SmartAccount 工具 |

其他关键目录：
- `contracts/solidity/src/`：`SmartAccount.sol`、`AuditAnchor.sol` 等链上合约
- `contracts/solidity/test/`：6 个 `.t.sol` 文件，共 94 个 `function test*`（见 §4）
- `contracts/solidity/out/`：本机已有编译产物，但已陈旧（见 §3.1）
- 安全与状态文档：`SECURITY.md`、`SECURITY_INVARIANTS.md`、`SECURITY_AUDIT.md`、`SECURITY_GAP_ANALYSIS.md`、`STATUS.md`、`README.md`

## 3. Node 测试基线

命令：`npm test`（在 `aegis-vault` 根执行）。
汇总：**750 tests，721 pass，29 fail，0 skipped**。

| Workspace | Tests | Pass | Fail | Skipped |
|---|---:|---:|---:|---:|
| `aegis-vault` (agent-keys) | 172 | 172 | 0 | 0 |
| `aegis-agent-payment-scan` | 6 | 6 | 0 | 0 |
| `aegis-agent-sdk` | 108 | 108 | 0 | 0 |
| `aegis-chain-adapters` | 17 | 17 | 0 | 0 |
| `aegis-chain-eth` | 92 | 84 | **8** | 0 |
| `aegis-chain-sol` | 6 | 6 | 0 | 0 |
| `aegis-guardrail-ap2` | 13 | 13 | 0 | 0 |
| `aegis-guardrail-mandate` | 28 | 28 | 0 | 0 |
| `aegis-guardrail-x402` | 30 | 30 | 0 | 0 |
| `aegis-erc8004` | 15 | 15 | 0 | 0 |
| `aegis-agent-mcp` (mcp-server) | 263 | 242 | **21** | 0 |
| **合计** | **750** | **721** | **29** | **0** |

未显示在输出中的 workspace：`aegis-vault-cli`、`aegis-vault-mcp`（无 `test` 脚本，`--if-present` 跳过）。

### 3.1 失败项定位与初步判断

失败测试名：

- `aegis-chain-eth`（8）：`offline sign → broadcast executeFromAgent → on-chain state`、`simulateExecuteFromAgent decodes typed reverts`、`emergency brake: pause/freeze/resume/unfreeze + reduce-only limit`、`session expiry enforced on-chain`、`payloadDigest / intentToStruct consistent with contract hashIntent`、`createChainConnection attaches to a deployed contract; revoke + typed privileged reverts`、`on-chain golden digest == GOLDEN_DIGEST`、`golden vectors broadcast on-chain: register golden session → execute GOLDEN_SIG`
- `aegis-agent-mcp`（21）：`smart_account_preview` / `smart_account_execute` / audit / metrics / restart recovery / simulation policy 等依赖本地区块链合约执行的用例

共同错误：`InvalidSignature` / `on-chain hashIntent == JS hashIntentDigest` / `JS digest == on-chain hashIntent`。

根因怀疑（待确认，不作为修复结论）：
- 本地编译产物 `contracts/solidity/out/SmartAccount.sol/SmartAccount.json` 的 `LastWriteTime` 为 **2026-08-20 20:46:20**；
- 合约源码 `contracts/solidity/src/SmartAccount.sol` 的 `LastWriteTime` 为 **2026-12-03 20:02:56**；
- 本机未安装 `forge`，无法重建产物；测试从 `contracts/solidity/out/` 加载旧字节码，导致链上 `hashIntent` 与当前 JS `hashIntentDigest` 不一致。
- 这批失败应记录为**基线环境/产物漂移**；修复前需在 CI（会先 `forge build`）或安装 Foundry 后复跑确认。

## 4. Solidity 测试基线

`contracts/solidity/test/` 文件：
- `AuditAnchor.t.sol`
- `IntentVerifier.t.sol`
- `Settlement.t.sol`
- `SmartAccount.t.sol`
- `V21Expectations.t.sol`
- `V2Expectations.t.sol`

`function test*` 计数：**94**。
执行结果：**未执行（环境缺口：`forge` 未安装）**。本轮按约定将合约测试标为缺口，不阻塞 JS 侧 P0 整改；但任何涉及 Solidity 的修复都必须由 CI 或补齐 Foundry 后验证。

## 5. 覆盖率

根/各 workspace `package.json` 未配置 `c8`/`nyc` 等覆盖率脚本，本轮无法给出覆盖率数字。记录为**度量缺口**。

## 6. 已有安全文档的状态体系现状

`SECURITY_INVARIANTS.md` 使用三级状态：
- `Specified`
- `Implemented`
- `Verified`

任务书要求统一为五级：`SPECIFIED` / `IMPLEMENTED` / `TESTED` / `SECURITY-REVIEWED` / `PRODUCTION-READY`。现状与目标存在差距，列入文档治理（P2）。

## 7. 基线边界与未做的事

- 未修改任何源码、测试或配置；仅新增本基线文件。
- 未安装 Foundry，未执行 Solidity 测试。
- 未执行任何真实链上支付或资金转移。
- 未向远程仓库推送。
- 未触碰 `NexusGenesis`（其工作区存在未提交修改和未跟踪的敏感文件，本轮不进入）。
- `SECURITY_FINDINGS.md` 与攻击测试结果将在逐项源码复核后单独产出。
