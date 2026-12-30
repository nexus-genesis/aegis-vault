# SECURITY_TEST_REPORT — 第一轮（P0-1 / P0-2）

> 日期：2026-12-30
> 分支：`security/p0-remediation`
> 范围：`aegis-vault`

## 1. 执行摘要

| 包 | 原有回归测试 | 新增攻击测试 | 合计 | 通过 | 失败 |
|---|---:|---:|---:|---:|---:|
| `aegis-guardrail-ap2` | 13 | 10 | 23 | 23 | 0 |
| `aegis-guardrail-x402` | 30 | 15 | 45 | 45 | 0 |
| `examples` 一致性检查 | 6 | — | 6 | 6 | 0 |

- 修改前已先运行新增攻击测试并记录失败（红）；修复后同一条命令转绿。
- 未执行真实链上支付、未修改部署配置、未提交 `main`、未推送远程。
- 基线中已知的 29 个失败（`aegis-chain-eth` 8 个、`aegis-agent-mcp` 21 个）来自陈旧 `SmartAccount.json` artifact 与缺少 `forge`，与本轮改动无关，见 `SECURITY_BASELINE.md` §3.1。

## 2. 执行命令

```powershell
# 修改前（红）
cd packages/guardrail-ap2
node --test test/security-attack.test.js

cd packages/guardrail-x402
node --test test/security-attack.test.js

# 修改后（绿）
cd packages/guardrail-ap2
node --test

cd packages/guardrail-x402
node --test

cd ../..
node scripts/check-guardrail-examples.mjs
```

## 3. 修改前失败证据（摘要）

- `guardrail-ap2`：`ctx.total` 覆盖 `snapshot.amount` 未抛错；`verifyCosignature` 对重新签名的 101 金额、替换币种/收款人/资产/链、明细合计不一致均返回 `ok:true`。
- `guardrail-x402`：`verifySettlement` 未导出；`withGuardrail` 在 `payment.amount`/`payment.payTo` 被改写后仍调用 `doPayment`。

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

### 尚未覆盖的攻击项（后续轮次）

- 预算并发突破、服务重启后预算重置、重复结算/失败重试（P0-3，第二轮）。
- 空白白名单绕过（P1-3）。
- 已撤销密钥使用、父进程失陷密钥暴露（P1-1/P1-2，第三轮）。
- 审计日志篡改（P1-5，第四轮）。

## 5. 回归结果

```
packages/guardrail-ap2: tests 23, pass 23, fail 0
packages/guardrail-x402: tests 45, pass 45, fail 0
check-guardrail-examples.mjs: all 6 guardrail examples passed
```

## 6. 约束确认

- 未修改 `NexusGenesis`。
- 未执行真实资金/链上支付。
- 未修改生产密钥或部署配置。
- 改动仅在 `security/p0-remediation` 分支。
