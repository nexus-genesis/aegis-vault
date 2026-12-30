# SECURITY_FINDINGS — 整改发现与修复记录（第一轮）

> 日期：2026-12-30
> 分支：`security/p0-remediation`
> 范围：`aegis-vault`（`NexusGenesis` 本轮不修改）
> 本轮覆盖：**P0-1（AP2）**、**P0-2（x402）**；P0-3 及后续项目在后续轮次继续核实。

---

## P0-1：AP2 Mandate 支付金额与授权金额未绑定

- **问题描述**
  - `toCheckoutMandate()` 允许调用方通过 `ctx.total` 覆盖授权快照中的 `snapshot.amount`；构造出的 Mandate 金额可大于授权金额，且 `aegis.snapshot_hash` 仍然指向原授权快照，`verifyCosignature()` 可以通过。
  - `verifyCosignature()` 只检查 payload hash、snapshot hash、decision、expiry、可选 mandateDigest 和 cosignature 本身，没有把 Mandate 的 `payment_details.total/currency/recipient/chain`、`checkout.total/contents` 与授权快照逐字段比对。
  - 订单明细 `contents` 没有求和校验，明细之和可以不等于总金额。
  - 金额使用 `String(...)` 松散处理，未拒绝浮点数。

- **源码位置（修复前）**
  - `packages/guardrail-ap2/src/index.js:78`：`total: String(ctx.total ?? snapshot.amount)`
  - `packages/guardrail-ap2/src/index.js:73-77`：`contents` 映射时未校验明细合计
  - `packages/guardrail-ap2/src/index.js:209-253`：`verifyCosignature()` 未做字段级绑定校验

- **攻击条件**
  - 调用方传入 `ctx.total`（如授权 100，传 101 或 1000）；或使用自定义/有缺陷的序列化器产出的 Mandate 被同一签名密钥协同签名。
  - 攻击者修改 Mandate 字段后重新计算 payload hash 并重新获得协同签名。

- **实际影响**
  - 授权 100 的金额可变成 101/1000（多付）。
  - 授权币种/资产合约、收款人、链 ID 可被替换。
  - 订单明细可被篡改或构造为与总金额不一致。

- **修复方案**
  - 新增原子单位金额解析 `atomicAmount()` / `atomicAmountString()`：只接受非负整数（字符串/safe integer/bigint），拒绝浮点数。
  - `ap2-v0.2` checkout 序列化器：
    - `total` 强制来自 `snapshot.amount`；
    - `ctx.total` 若提供且不等于 `snapshot.amount`，抛错；
    - `contents` 每项价格必须为整数原子单位；非空明细求和必须等于 `snapshot.amount`。
  - `bind()` 在签名前额外校验 `mandateSnapshotErrors()`，任何不一致直接拒绝，不产生协同签名。
  - `verifyCosignature()` 增加验证端字段级校验：`payment_details.total/currency/recipient/chain`、`checkout.total`、`checkout.contents` 合计均必须与授权快照一致。

- **修改文件**
  - `packages/guardrail-ap2/src/index.js`

- **对应测试**
  - `packages/guardrail-ap2/test/security-attack.test.js`（10 个攻击/边界用例）
  - 既有 `packages/guardrail-ap2/test/guardrail-ap2.test.js`（13 个回归用例）

- **测试结果**
  - 修改前：攻击用例按预期失败（金额/币种/收款人/资产/链/明细篡改未被拒绝）。
  - 修改后：`node --test` 在 `packages/guardrail-ap2` 共 **23 tests，23 pass，0 fail**。

- **残余风险**
  - 授权快照本身不包含订单明细，因此两条明细只要合计等于授权金额，无法证明逐条明细与原始订单一致；当前保证的是“合计不超授权”。
  - 自定义 `specVersion` 序列化器如果不产生标准 `checkout`/`payment_mandate` 形状，字段级校验无法覆盖，需要该序列化器自行承担等价义务；本轮只对内置 `ap2-v0.2` 做完整字段绑定。
  - 未改变 AP2 SD-JWT/JWS 外层封装；封装层仍需集成方自行验证。

---

## P0-2：x402 授权快照与实际结算请求未绑定

- **问题描述**
  - `verifySnapshot()` 只验证快照自身的 decision、有效期、签名和 nonce，不接收/不比较实际结算请求字段。
  - `withGuardrail()` 在 `evaluatePayment()` 期间若调用方在异步签名等待窗口修改原 `payment` 对象，会把被篡改的金额/收款人传给 `doPayment()`，而授权快照仍是旧值。
  - 没有统一的 `verifySettlement()` 入口来同时校验快照与实际结算内容。
  - 重复使用同一快照/结算的防重放依赖调用方主动传 nonce registry，且缺少“结算字段不匹配时不消耗 nonce”的保护。

- **源码位置（修复前）**
  - `packages/guardrail-x402/src/index.js:368-380`：`withGuardrail()`
  - `packages/guardrail-x402/src/index.js:408-454`：`verifySnapshot()`

- **攻击条件**
  - 资源服务器/中继者收到的结算请求金额、资产、收款人、链、requestId、agentId、purpose、nonce 与快照不一致。
  - 调用方在 `withGuardrail()` 等待签名期间修改 `payment.amount` 或 `payment.payTo`。
  - 重放同一授权快照进行第二次结算。

- **实际影响**
  - 授权 100 可实际结算 101/1000。
  - 授权收款人/资产/链可被替换。
  - 被篡改的 payment 可绕过授权快照进入 `doPayment()`。
  - 授权快照可被重复使用。

- **修复方案**
  - 新增字段比对函数 `compareBindingFields()` 和 `settlementBindingErrors()`：比较 `amount`（原子整数相等）、`asset`、`payTo`、`chain`、`purpose`、`requestId`，以及完整结算的 `agentId`、`nonce`、可选 `expiresAt`；任一不一致返回错误。
  - 新增导出 `verifySettlement(snapshot, settlement, options)`：
    1. 先以 `consumeNonce:false` 调用 `verifySnapshot()` 验证快照签名/decision/有效期；
    2. 逐字段比较结算与快照；
    3. 只有全部字段通过后才消费 nonce（防 DoS：不合法结算不消耗合法 nonce）；
    4. 任一步失败返回 `{valid:false, reason}`，不进入执行。
  - `withGuardrail()` 在调用 `doPayment()` 前用 `compareBindingFields()` 再次核对当前 `payment` 与已授权快照；不一致返回 `allowed:false` 并拒绝执行，不把篡改后的 payment 交给支付回调。

- **修改文件**
  - `packages/guardrail-x402/src/index.js`

- **对应测试**
  - `packages/guardrail-x402/test/security-attack.test.js`（15 个攻击/边界用例）
  - 既有 `packages/guardrail-x402/test/guardrail-x402.test.js`（30 个回归用例）

- **测试结果**
  - 修改前：攻击用例失败（`verifySettlement` 不存在；`withGuardrail` 放行被篡改的 payment）。
  - 修改后：`node --test` 在 `packages/guardrail-x402` 共 **45 tests，45 pass，0 fail**。
  - 6 个 guardrail 示例一致性检查全部通过：`node scripts/check-guardrail-examples.mjs` → `all 6 guardrail examples passed`。

- **残余风险**
  - `verifySettlement()` 是新增 API；已有外部集成方必须显式在结算前调用，未调用时旧行为不变。
  - `withGuardrail()` 只比对支付字段，不校验外部 `doPayment()` 内部是否换用了不同请求；资源服务器侧仍需调用 `verifySettlement()` 作为最终门禁。

---

## P0-3：x402 日累计预算并发绕过与重复支付

- **问题描述**
  - 原默认账本 `createInMemorySpendLedger` 仅保存进程内 Map，多实例各算各的额度；没有持久化。
  - 预占没有唯一 `reservation_id`；`release(agentId, amount)` 按金额匹配，可能释放错误的预占。
  - 没有交易状态机，预占与已消费不区分，结算确认没有转已消费的入口。
  - 没有重试幂等键，重复提交可能重复占用或重复放行。
  - 预占只在内存中、没有显式超时回收/跨日规则。

- **源码位置（修复前）**
  - `packages/guardrail-x402/src/index.js` 旧 `createInMemorySpendLedger`（`pending`/`reserve`/`release`）
  - `packages/guardrail-x402/src/index.js` 旧 `withGuardrail()`（执行后不结算/不失败释放）

- **攻击条件**
  - 两个实例各自持有内存账本同时请求；或同一 `idempotencyKey` 被重试；或支付失败/超时后预占不释放；或进程重启后丢失已消费记录；或跨 UTC 日边界继续消耗旧额度。

- **实际影响**
  - 多实例可将日额度放大 N 倍；重复请求可重复占用/放行；失败/超时长期占用额度；重启后额度被重置；跨日规则不确定。

- **修复方案**
  - 将账本抽象为可注入共享存储的异步接口，完整方法契约见 `packages/guardrail-x402/src/index.js` 的 `createInMemorySpendLedger` 注释；提供：
    - `createInMemorySpendLedger`（单进程参考实现/共享对象可跨实例）
    - `createFileSpendLedger(filePath)`（原子 rename 的持久化参考实现，用于重启测试）
  - 增加状态机常量 `RESERVATION_STATES`：`CREATED → RESERVED → PENDING → SETTLED`，失败/超时进入 `FAILED` / `EXPIRED` 并释放预占。
  - 每次预占生成唯一 `reservationId`（`rsv_*`）；增加 `markPending` / `settle` / `fail` / `expireStale` / `get` / `list` / `lookup`。
  - 只有 `settle()` 后预占才转入已消费（按 UTC 日分桶）；`fail()` / 超时 `EXPIRED` 释放预占。
  - 重试幂等：透传 `payment.idempotencyKey`（可选，向后兼容），相同 `(agentId, idempotencyKey)` 的活跃/已结算预占返回 `duplicate`，不再占用、不二次签发授权；失败/过期后允许重试新预占。
  - 日额度在 00:00 UTC 重置；活跃预占在跨日时仍继续占用直到结算/失败/过期；已消费按结算时刻归入对应 UTC 日。
  - `evaluatePayment()` 返回 `reservationId` / `reservationState`；guardrail 暴露生命周期方法；`withGuardrail()` 在支付前 `RESERVED→PENDING`，支付成功后 `settle()` 转已消费，支付异常时 `fail()` 释放；签名失败也会把预占标记 `FAILED`。

- **修改文件**
  - `packages/guardrail-x402/src/index.js`

- **对应测试**
  - `packages/guardrail-x402/test/security-budget.test.js`（11 个攻击/验收用例）
  - 原有 `guardrail-x402.test.js`（30 个）与 `security-attack.test.js`（15 个）回归

- **测试结果**
  - 修改前：预算攻击用例失败（缺少 reservation_id、状态机、持久化、重复幂等、超时回收）。
  - 修改后：`packages/guardrail-x402` 共 **56 tests，56 pass，0 fail**。
  - 6 个 guardrail 示例一致性检查全部通过。

- **残余风险**
  - 默认账本仍是单进程内存实现；多实例部署必须注入 Redis/数据库等共享适配器，否则仍是各算各的。文件账本为单主机参考实现，多进程并发写同一文件未做跨进程锁。
  - `idempotencyKey` 为显式 opt-in；未传时仍按每次新交易处理（为保持既有测试/调用兼容）。建议接入方在 x402 请求重试链路透传该字段。
  - `withGuardrail()` 以 `doPayment()` 成功返回作为结算确认；真实链上结算场景应由调用方在链上回执确认后显式调用 `guardrail.settle()`。
  - 若调用方同时传入 `spentToday` 与账本内已结算消费，会同时计入（fail-safe 保守，可能误拒但不会突破）。
  - 超时回收是懒触发（下一次读/预占时清理），不是后台定时任务；不调用账本方法时内存记录不会主动删除。
