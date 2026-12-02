# Phase 2b — 审计增量范围（结算腿 / Spend Mandate / AP2 授权绑定）

本文件是 [`PHASE2-AUDIT-SCOPE-SPEC.md`](./PHASE2-AUDIT-SCOPE-SPEC.md) 的**增量附件**，不替代原范围。
原六个域（A–F）保持不变；本文件只覆盖 2026-12 新增、原范围未包含的代码。

## 1. 为什么需要增量

原 Phase 2 范围的共同前提是"**合约不移动资金**"：`executeFromAgent` 只校验、只发事件。
这个前提已经改变，且新增了一条链下验证路径和一个证据绑定字段：

| 变更 | 后果 |
|---|---|
| 合约开始真实转账 | 出现重入面、代币兼容面、部分执行面——原范围的威胁模型没有覆盖 |
| 新增离线 mandate 校验器 | 出现跨语言规范化差异、签名域混淆两类新风险 |
| AP2 证据可绑定授权摘要 | 出现"证据降级"（producer 省略绑定视为合规）风险 |

一句话：**原审计范围内的不变量大多没变，但它们的资金落点变了。**

## 2. 增量范围（In scope）

| 对象 | 位置 | 规模 |
|---|---|---|
| 结算腿 | `contracts/solidity/src/SmartAccount.sol`（`settlementToken`、`enableSettlement`、`_safeTransfer`、`_parseAddress`、`nonReentrant`、`executeFromAgent` 尾段） | ~141 行增量 |
| 结算测试 | `contracts/solidity/test/Settlement.t.sol`、`test/mocks/MockERC20.sol`、`test/mocks/NonStandardERC20.sol` | 9 用例 |
| Mandate 校验器 | `packages/guardrail-mandate/src/index.js` | ~330 行 |
| Mandate 规范 | `docs/SPEND-MANDATE-SPEC.md` | 输入格式定义 |
| AP2 增量 | `packages/guardrail-ap2/src/index.js`（`aegisBinding` 的 `mandate_digest`、`verifyCosignature` 的 `expected.mandateDigest`） | ~20 行 |

关键不变量：INV-010 / INV-011 / INV-012（见 `SECURITY_INVARIANTS.md`）。

## 3. 重点问题清单

### 域 G — 结算腿（Solidity）

1. **重入**：恶意代币在 `transfer` 中回调 `executeFromAgent` / `enableSettlement` / `revokeSession`，`nonReentrant` 是否覆盖全部状态变更入口？未加锁的外部可见函数是否可被用来绕过限额？
2. **代币兼容**：`_safeTransfer` 对"返回 `false`"与"无返回值"的处理是否与主流 ERC-20 实现一致？是否存在既返回 `false` 又实际转账的恶意代币，使账户记账与真实余额背离？
3. **失败原子性**：转账在 `Executed` 事件之前执行——若代币消耗大量 gas 导致整笔失败，是否存在"事件已发、钱未到"或反向的窗口？
4. **地址解析**：`recipient` 字符串 → 地址的解析是否存在前导零、超长、大小写、`0x` 缺失等歧义，导致解析结果与白名单比对结果不一致（白名单存字符串，转账用解析后地址）？
5. **绑定时机**：`enableSettlement` 与 `revokeSession` / `pause` 的竞态；owner 轮换后旧绑定是否仍有效应有效。
6. **升级/迁移**：结算绑定没有事件索引时的可观测性缺口（是否需要 `SettlementEnabled` 事件）。

### 域 H — Mandate 校验器（JavaScript）

1. **规范化唯一性**：`canonicalizeMandate` 的字节输出是否与其它语言（Go/Python/Rust）的常见 JSON 实现存在差异？重点：非 ASCII、控制字符转义、负数零、`-0`、大整数、代理对。
2. **逐字节比对的可绕过性**：是否存在"输入与规范输出字节相同但语义不同"的构造（Unicode 同形、组合字符）？
3. **域分隔**：`keccak256(DOMAIN ‖ bodyHash)` 的拼接是否存在长度扩展或跨协议复用？换链是否只需换 `chainId`（当前签名不绑定链，仅绑定 `chainId` 字段）？
4. **签名层**：low-`s` 检查是否与合约 `_recover` 完全一致；`v ∈ {27,28}` 之外的值处理；恢复失败是否 fail-closed。
5. **密钥混淆**：owner 签名与 agent 签名使用同一恢复函数——是否存在把 owner 签的 mandate 当作 agent 授权（或反向）的路径？当前靠 `mandate.agentKey` 字段绑定，该字段本身是否被 owner 签名覆盖？
6. **版本降级**：`v != 1` 一律拒绝；未来 v2 上线时，旧验证器是否会接受新格式（前向兼容策略）。
7. **调用方状态**：`nonceHighWater` / `dailySpent` 由调用方提供——验证器是否在文档与 API 上足够明确，避免集成方"传 0 即等于关闭防重放"。

### 域 I — AP2 授权绑定

1. **降级攻击**：`mandate_digest` 为可选。验证方未显式要求时，"未绑定授权的证据"会通过结构校验。这是设计选择还是缺口？验收策略应如何表述？
2. **哈希域分离**：`payload_hash` 与 `snapshot_hash` 使用同一 keccak 构造；两者是否可能碰撞式互换（把 snapshot 哈希塞进 payload 字段）？
3. **可选字段的规范化**：`undefined` 被 canonicalize 丢弃——是否存在攻击者构造"键存在但值为 undefined/null"使哈希在两种语义下相同的路径？

## 4. 明确排除（Out of scope）

- 原 Phase 2 的域 A–F（信封 KDF、派生、接管、会话收窄、内存卫生、多链派生）——已覆盖，不重复。
- Solana 链上强制（不存在，见规范 §13.10）。
- AP2 / SD-JWT 的 JOSE 信封（由集成方负责）。
- 前端 / MCP 工具层的变更。

## 5. 测试资产

审计方可直接复用：

| 范围 | 命令 | 规模 |
|---|---|---|
| 结算腿 | `forge test --use 0.8.24`（`contracts/solidity`） | 47 |
| Mandate + AP2 + 其余发布包 | `npm run test:release-packages` | 697 |
| 规范向量 | `npm test --workspace packages/guardrail-mandate` | 28 |

CI 在 Node 18/20/22 与 foundry 三个 job 上全量运行（`.github/workflows/ci.yml`）。

## 6. 交付物

沿用 Phase 2 的严重度分级与报告格式。额外要求：

- 对域 G 的每个问题给出**具体攻击合约或交易序列**，不接受"理论上可能"。
- 对域 H 给出至少一组**跨语言规范化差异**的实证（若存在）。
- 明确列出"必须由 owner 承担、代码无法缓解"的残余风险（例如 owner 私钥泄露）。
