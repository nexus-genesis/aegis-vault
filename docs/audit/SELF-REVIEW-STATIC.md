# 自审记录 — 静态分析（Slither）

**日期**：2026-12-02  
**对象**：`contracts/solidity/src/`（`SmartAccount.sol`、`DenyList.sol`、`AuditAnchor.sol`）  
**工具**：Slither（pip 安装，2026-12 版本）、solc 0.8.24、Foundry 框架

```bash
cd contracts/solidity
FOUNDRY_SOLC=0.8.24 forge build --use 0.8.24 --build-info
python3 -m slither . --compile-force-framework foundry --filter-paths "lib/|test/"
```

> `foundry.toml` 里 solc 指向 Windows 沙箱二进制，必须用 `FOUNDRY_SOLC`/`--use` 覆盖；
> 这是本地环境的已知问题，CI 同样用 `--use 0.8.24`。

## 汇总

| 严重度 | 数量 | 结论 |
|---|---|---|
| Critical / High | **0** | — |
| Medium | 5 | 4 个哨兵值比较误报 + 1 个已由调用方兜底 |
| Low | 6 | `block.timestamp` 窗口逻辑 |
| Informational / Optimization | 6 | 复杂度、低级调用、assembly、immutable 建议 |

**无阻塞项。** 以下逐条处置，供审计方复核而非重复发现。

## Medium 逐条

| # | 检测项 | 位置 | 处置 |
|---|---|---|---|
| 1–4 | `incorrect-equality` | `_rollWindow` / `_rollAccountWindow` / `_currentSessionSpent` / `_currentAccountSpent` 的 `start == 0 \|\| …` | **接受**。`start == 0` 是"窗口未初始化"的哨兵值，不是余额/地址等式判断。变量只在首次使用时被写为 `block.timestamp`，链上时间戳不会回退到 0。审计方如需可将其改为 `start != 0 && …` 的等价写法，语义不变。 |
| 5 | `uninitialized-local` | `_parseAddress` 的 `address out` | **接受，fail-closed**。`out` 由 Solidity 零初始化；解析失败返回 `address(0)`，唯一调用点 `executeFromAgent` 立即 `if (to == address(0)) revert InvalidRecipient()`，因此不存在"静默转给 0 地址"的路径。测试 `test_bad_recipient_reverts` 覆盖。 |

## Low / Informational 说明

- **`timestamp`（6 处）**：日窗口 `block.timestamp - start >= DAY_WINDOW` 使用区块时间，验证者可在秒级窗口内微调。影响被限制在"窗口边界提前/延后数秒"，不改变日累计上限的硬边界。已在规范 §13.7 与 INV-007 中记录。
- **`low-level-calls`**：`_safeTransfer` 的有意设计——需兼容不返回值的 ERC-20；返回值与空返回都已显式处理，且有 `test_settlement_reverts_when_token_returns_false` 与 `test_settlement_accepts_nonreturning_token` 锁定。
- **`assembly`**：`DenyList.normalize` 的地址小写化，输入为 40 位 hex，无内存越界路径。
- **`cyclomatic-complexity`（19）**：`executeFromAgent` 是顺序校验流水线，分支数与不变量一一对应。不建议拆分——拆分会把"全部检查通过后才转账"的顺序保证打散。
- **`immutable-states`**：`owner` / `emergencyKey` / `accountMaxDaily` 构造后不再写。改为 `immutable` 可省 gas，但会改变存储布局，留待审计后统一处理，不在本次变更内。

## 本次未覆盖（明确不在自审范围）

1. **跨语言规范化一致性**：JS 校验器与 Solidity 的摘要是否对每个字节一致，需差分测试或人工审计（见 AUDIT-SOW-EXTERNAL §3 交付物 3）。
2. **密钥托管层（Lot A）**：本记录只覆盖合约。
3. **经济与激励风险**、**链下状态机**（relayer、nonce 水位持久化）。
4. **形式化验证**：未做。

## 结论

静态分析未发现 Critical/High。5 个 Medium 均为设计选择或已被调用方 fail-closed 兜底，
不构成修复项；列在此处的目的是让审计方把时间花在未覆盖的 1–4 项上。
