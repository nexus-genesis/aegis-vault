# SECURITY_FINDINGS — 整改发现与修复记录（第一至四轮）

> 日期：2026-12-30
> 分支：`security/p0-remediation`
> 范围：`aegis-vault`（`NexusGenesis` 本轮不修改）
> 已覆盖：**第一轮 P0-1（AP2）/ P0-2（x402）**、**第二轮 P0-3（预算/状态机）**、**第三轮 P1-1 ~ P1-4**、**第四轮 P1-5（审计日志完整性）**，以及后续任务 1~18 补充（最新任务 15~18：MCP transport 可插拔鉴权、单进程限流与密钥轮换重叠、pause/resume 与 freeze/unfreeze 冷却结束成功集成测试、`node:sqlite` experimental 依赖评估）。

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
  - 默认账本仍是单进程内存实现；文件账本为单主机单写者参考实现，多进程并发写同一文件未做跨进程锁。**任务 2 补充**：新增 `createSqliteSpendLedger(filePath)`（`node:sqlite`，WAL + `BEGIN IMMEDIATE` 事务）用于同机/共享卷多进程共享账本，2 进程并发预占与共享幂等测试通过。**任务 8 补充**：新增 `createRedisSpendLedger(client)`（单 key JSON 状态 + 服务端 Lua 原子 `EVAL`，任意精度十进制金额，fail-closed），用真实 Lua VM + 内存 Redis 命令模拟器 7 测试验证并发不超卖/幂等/状态机/任意精度/guardrail 集成；**未连接真实 Redis 服务/集群**做持久化与故障切换验证，生产前仍需真实 Redis 演练。
  - `idempotencyKey` 为显式 opt-in；未传时仍按每次新交易处理（为保持既有测试/调用兼容）。建议接入方在 x402 请求重试链路透传该字段。
  - `withGuardrail()` 以 `doPayment()` 成功返回作为结算确认；真实链上结算场景应由调用方在链上回执确认后显式调用 `guardrail.settle()`。
  - 若调用方同时传入 `spentToday` 与账本内已结算消费，会同时计入（fail-safe 保守，可能误拒但不会突破）。
  - 超时回收是懒触发（下一次读/预占时清理），不是后台定时任务；不调用账本方法时内存记录不会主动删除。

---

## P1-1：Signer Worker 进程隔离的威胁模型与密钥泄露边界

- **问题描述**
  - `packages/agent-keys/src/signer.js` 原头部声称 “Addressed: Parent process fully compromised”，但 `spawnSigner()` 通过初始化 IPC 向 worker 传递 `envelope` 和 `password`。父进程在 spawn 时同时持有密文和明文密码，完全失陷的父进程可以离线解密或截获初始化消息。
  - 因此子进程隔离只在**初始化之后**限制“只能请求签名、且受策略约束”，不是父进程失陷下的密钥机密性边界。
  - 发现附带缺陷：`spawnSigner()` 在初始化失败/超时时原先没有杀死 worker，可能遗留持有分片密钥的子进程。
  - 未对 worker stderr / init 错误做密码/长十六进制密钥脱敏。

- **源码位置**
  - `packages/agent-keys/src/signer.js`（原 THREAT MODEL 段落、`spawnSigner` init IPC）
  - `packages/agent-keys/src/signer-worker.js`（init 错误响应）

- **攻击条件 / 影响**
  - 父进程被注入/内存泄漏时，攻击者可拿到 envelope + password，直接解密所有 Agent 私钥；还能在 init 阶段记录密码。原文档却声称已处理，属于安全承诺过度。

- **修复方案**
  - 修改 `signer.js` 头部为 `TRUST BOUNDARY / THREAT MODEL`：明确 `parent process fully compromised` 为 **NOT ADDRESSED**；明确 KMS/HSM 未实现；说明本地进程隔离仅提供初始化后的签名中介。
  - 新增机器可读 `SIGNER_SECURITY_MODEL`（`parentCompromiseConfidentiality: 'not-addressed'`, `kmsBacked: false`）并导出。
  - 新增 `redactSignerSecrets()`：父侧 stderr 与 worker init 错误响应脱敏密码/长 hex 私钥；`password` 在 init 帧入队后释放本地引用（best-effort，JS 字符串不可原地清零）。
  - 初始化失败/超时时主动 `SIGKILL` worker，避免遗留进程。
  - 更新 `SECURITY_INVARIANTS.md` INV-001 记录已知风险。

- **修改文件**
  - `packages/agent-keys/src/signer.js`
  - `packages/agent-keys/src/signer-worker.js`
  - `packages/agent-keys/src/index.js`
  - `SECURITY_INVARIANTS.md`

- **对应测试**
  - `packages/agent-keys/test/security-signer-trust.test.js`（4 个用例）

- **测试结果**
  - `packages/agent-keys` 测试：**184 tests，184 pass，0 fail**（npm test；任务 7 后）。

- **任务 7 补充（外部 KMS/HSM 签名适配器 + 去掉 envelope/password 的签名路径）**
  - 新增 `packages/agent-keys/src/external-signer.js`：`createExternalSigner({ provider, keyId, publicKey, address?, policy?, timeoutMs? })` / `ExternalSignerHandle` / `createHttpProvider({ url, token, keyId, ... })` / `EXTERNAL_SIGNER_SECURITY_MODEL`。
  - 该路径**不接收 envelope/password、不持有私钥**：只向外部 provider 请求对精确 UTF-8 消息的 ML-DSA-44 签名；返回签名先在本地用 ML-DSA 公钥验签，失败/长度错误/错密钥一律 fail-closed。沿用 `sign()` / `signIntent()` / `signMessage()` 通道：hash-shaped 与 `agent_asset_intent` 不能走 `signMessage`；`signIntent` 的金额取自被签 payload；可选 `policy` 为客户端纵深防御（非信任边界，父进程失陷可绕过，真实授权需 provider 侧策略/链上校验）。
  - HTTP provider 强制 `https://`（仅 localhost/127.0.0.1 允许 `http://` 供本地测试），支持 Bearer token，错误信息不泄露 token，带超时与失败状态处理；请求体只含 `operation/keyId/scheme/message`，不含私钥/密码/envelope。
  - 机器可读 `EXTERNAL_SIGNER_SECURITY_MODEL`：`keyMaterialInProcess:false`、`requiresEnvelopeOrPassword:false`、`parentCompromiseConfidentiality:'depends-on-provider-auth-and-key-policy'`、`localWorkerParentCompromise:'not-addressed'`。
  - **测试**：`packages/agent-keys/test/security-external-signer.test.js` **8 个用例**（模型声明；无 envelope/password/privateKey 的 handle 与 hash 签名、请求体检查；signMessage 拒绝 hash-shaped/asset-intent 且不调用 provider；signIntent 金额绑定与策略超限/缺金额 fail-closed；sign() 策略缺金额/超限拒绝；错密钥签名拒绝；HTTP TLS 边界/401 不泄露 token/超时；close 后拒绝签名）。`packages/agent-keys` **184/184 pass**。
  - **残余风险（仍未关闭 R-P1-1）**：仅用本地 mock remote signer 验证适配器与协议；**未接入真实 KMS/HSM/PKCS#11 设备，未配置生产 IAM/密钥策略/TLS-mTLS/监控/凭据轮换**；父进程若持有有效 provider 凭据仍可在 provider 策略范围内请求签名（需要 provider 侧审批/速率/策略控制）；本地 `spawnSigner` 仍传 envelope+password，对父进程完全失陷仍为 **NOT ADDRESSED**。

---

## P1-2：PQC 根身份与链上地址绑定（架构评估）

- **问题描述**
  - Agent 根身份为 ML-DSA（PQC），链地址由 PQC 私钥域分离派生；但 EVM `SmartAccount` 链上只验证 secp256k1 地址，链上无法证明地址来自 PQC 根。
  - 缺少根身份注册记录（PQC 公钥、派生版本、地址、有效期、PQC 根签名），也缺少根身份轮换/全局撤销机制。
  - 不得把 ML-DSA 身份描述为 EVM 交易签名的后量子替代品。

- **源码/文档位置**
  - `contracts/solidity/src/SmartAccount.sol`（`ecrecover` / secp256k1 会话验证）
  - `SECURITY_INVARIANTS.md` §3.0；`docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md`；`docs/SPEND-MANDATE-SPEC.md`；`docs/2026-12-04-pqc-scheme-hardening-log.md`

- **本轮处理**
  - 第一轮只形成技术方案与兼容性评估，**未修改链上协议、密钥格式或派生算法**；新增 `docs/security/PQC-IDENTITY-BINDING-ASSESSMENT.md`：现状表、信任边界、方案 A/B/C 兼容性、根身份注册/轮换/撤销流程。
  - **任务 4（方案 B 落地）**：新增独立合约与链下记录模块，**不修改 `SmartAccount` ABI/存储/验签与 `registerSession` 语义**。
    - `contracts/solidity/src/RootIdentityRegistry.sol`：`registryKey`（部署者）唯一可写；`registerRootIdentity` / `rotateRootIdentity`（旧 `supersededBy=new`、新 `supersedes=old`）/ `revokeRootIdentity`；`isRootActive`（存在、未撤销、未轮换、`block.timestamp ∈ [issuedAt, expiresAt]`）；`getRoot`；事件 `RootRegistered/RootRotated/RootRevoked`；错误 `NotRegistryKey/InvalidRootRecord/RootAlreadyExists/RootNotFound/RootNotActive`。链上只存 `recordHash` 承诺与状态字段，**不验证 ML-DSA 签名**。
    - `packages/chain-eth/src/root-identity.js`：`computeRootId`（`keccak256("aegis-root-identity|scheme|schemeVersion|" || pqcPublicKey)`）、`canonicalRootIdentityPayload`（键排序显式字段白名单）、`hashRootIdentityRecord`、`createRootIdentityRecord`（`deriveEthWalletFromPQC` + ML-DSA `signSync`）、`verifyRootIdentityRecord`（异步验签 + scheme/`derivationVersion` fail-closed + rootId 一致 + 时间窗）、`verifyRootIdentityForAddress`（比对会话 `agentEvmAddress`）、`rootIdentityToRegistryArgs`。导出到 `index.js` 与 `./root-identity` 子路径。
    - **诚实边界**：现有 ETH 派生以 PQC 私钥哈希为种子，公钥无法反推地址，因此记录是“PQC 根私钥持有者签名的地址声明”，不是公钥确定性派生证明；链上 registry 是受信 `registryKey` 管理员清单，不是 trustless PQC 验签；`SmartAccount` 不自动强制 session 地址等于记录地址；`revokeRootIdentity` 不替代 `revokeSession`（旧会话仍需撤销）；Solana 地址仅记录为字段；任务 5 已新增 `aegis-guard` Program/PDA 源码但未部署/未 runtime E2E，Solana 当前仍按链下软约束对待。
    - **测试**：`contracts/solidity/test/RootIdentityRegistry.t.sol` 11 个（权限、参数校验、注册/读取、重复拒绝、轮换标记旧 superseded、非法轮换、撤销与重复撤销、已撤销不可轮换、时间窗、未知根）；`packages/chain-eth/test/security-root-identity.test.js` 5 个（生成/验证/派生地址一致；篡改 `ethAddress`/`expiresAt`/`derivationVersion`/`rootSignature`/`pqcPublicKey` 被检测；过期/未生效与 `checkTime:false`；`supersedes` 纳入签名/`recordHash`；registry 参数与零值 `solAddress` 确定性）。Solidity 108/108、chain-eth 108/108、root Node 835/835 通过。

- **任务 19（强制绑定与根撤销级联，协议/合约类）**：
  - `SmartAccount.sol` 追加 `rootRegistry` / `sessionRootId` / `_rootSessions`（不改变既有槽位）：`bindRootRegistry(address)`（onlyOwner，非零且有代码，**一经绑定不可更换**）；绑定后 legacy `registerSession` 拒绝（`RootBindingRequired`），新增 `registerRootBoundSession(SessionRegistration,bytes32 rootId)` 要求 `rootRegistry.isRootActive(rootId)` 且 `record.ethAddress == agentEvmAddress`；`executeFromAgent` 每次实时校验根 active 与地址一致（根撤销/轮换/过期**立即拒绝执行**），`sessionMaxLoss` 根失效归零；`cascadeRootRevocation(rootId)`（permissionless，仅根 inactive 可调用，幂等）物化 `sessions[].revoked=true`，并提供分页版 `cascadeRootRevocationPaged`、`rootSessions`、`isSessionRootActive`。
  - `RootIdentityRegistry.sol` 注释更新为与 SmartAccount 绑定契约；`ChainConnection` 新增 `bindRootRegistry` / `registerRootBoundSession` / `cascadeRootRevocation` 与只读包装；`DeploySmartAccount.s.sol` 必填 `ROOT_REGISTRY_ADDR` 并在同一广播序列内绑定。
  - **诚实边界**：未调用 `bindRootRegistry` 的既有部署仍为 legacy/unbound（需部署新实例迁移）；绑定后既有未绑定根的会话按 `RootBindingRequired` fail-closed；链上仍不验证 ML-DSA（受信 `registryKey` 清单），地址一致仅证明链下 PQC 根签名声明的地址与链上登记地址一致，不证明公钥确定性派生；物化 revoked 需调用 permissionless 级联（未物化前执行路径已拒绝、`sessionMaxLoss=0`）；JS 内存模拟引擎与 MCP `smart_account_setup` 默认部署路径未接入根绑定；协议/ABI/存储变更需独立评审与真实测试网验证。
  - **测试**：`contracts/solidity/test/RootBoundSmartAccount.t.sol` 14 个（bind 权限/校验/不可更换/事件、legacy 拒绝、未绑定拒绝、未知/零/撤销/过期/未生效/地址不匹配根拒绝、成功绑定视图、执行成功、根撤销/过期即时拒绝、级联权限/幂等/分页、轮换、未绑定 legacy 回归）；`packages/chain-eth/test/security-root-binding.test.js` 3 个（ChainConnection 参数校验 + 本地真实 EVM 链 E2E：ML-DSA 记录验签 → registry 注册 → 绑定 → legacy 拒绝 → 地址不匹配拒绝 → 根绑定注册 → 执行成功 → 根撤销后 `RootBindingInactive`/`sessionMaxLoss=0` → 级联 `revoked=true` → `SessionRevokedError`；未绑定账户拒绝）。Solidity **122/122**、chain-eth **111/111**、根 Node **881/881** pass。

- **建议方案**
  - 短期维持方案 A（链下 PQC 验签 + 链上 ECDSA 锚），但文档/UI 明确边界。
  - 方案 B 的 `RootIdentityRecord` 链下签名/验签与独立 `RootIdentityRegistry` 已实现（任务 4），任务 19 起新部署应绑定 registry 并使用 `registerRootBoundSession`（`DeploySmartAccount.s.sol` 强制 `ROOT_REGISTRY_ADDR`）；后续：MCP `smart_account_setup`/JS 模拟引擎接入根绑定、为旧合约部署迁移脚本/新实例、把 `recordHash` 锚定到 `AuditAnchor`、引入受信管理员的去信任化/多签治理。
  - 方案 C（链上 ML-DSA 验签）继续暂不部署（gas 1.2M–9.7M/次）。

- **残余风险**
  - 链上 `RootIdentityRegistry` 不验证 ML-DSA，写入依赖受信 `registryKey` 单点；链下无法从 PQC 公钥确定性重算 ETH 地址（仅验证签名声明）；任务 19 仅在调用 `bindRootRegistry` 的合约实例上强制根绑定与运行时级联，未绑定的既有部署仍为 legacy、需迁移；物化 `sessions[].revoked` 依赖有人调用 permissionless 级联（但执行路径已实时拒绝）；JS 模拟引擎/MCP 部署路径未接入；链上仍只做 secp256k1 `ecrecover`，不具备后量子验签能力。

---

## P1-3：空白白名单默认行为（fail-closed）与跨层语义统一

- **问题描述**
  - Solidity `SmartAccount._inList` / `_inAddressList` 对空数组返回 `true`（不限制）。
  - JS `chain-eth` 旧 `normalizeWhitelist` 对缺失维度返回 `undefined`（不限制），对空数组拒绝；`guardrail-x402` 旧 `checkScoping` 对缺失维度不限制、空数组拒绝。
  - 跨层语义不一致：同一“空白名单”在链上允许、在 JS 侧拒绝；注册遗漏白名单可能导致链上授权过宽。
  - 缺少显式“开放”状态，无法区分未配置 / 明确禁止 / 明确开放 / 指定白名单。

- **源码位置**
  - `contracts/solidity/src/SmartAccount.sol` 的 `_inList`、`_inAddressList`、`_toAddressList`
  - `packages/chain-eth/src/smart-account.js` 的 `normalizeWhitelist` 与执行阶段白名单检查
  - `packages/guardrail-x402/src/index.js` 的 `normalizeAllowedSet` / `checkScoping`

- **修复方案**
  - 四状态模型：`unconfigured` / `deny-all` / `open` / `allowlist`。
  - Solidity：
    - 空数组改为返回 `false`（fail-closed deny-all）。
    - 显式开放写 `"*"`；字符串哈希维度匹配 `keccak256("*")`；地址维度在 `_toAddressList` 将 `"*"` 存为保留哨兵 `address(1)`，`_inAddressList` 命中哨兵即允许（文档注明 `address(1)` 不得作为真实收款人）。
  - `chain-eth` JS 模拟：
    - `normalizeWhitelist` 缺失/`null`/空数组都归一为 `[]`（deny-all）；`"*"` 保留为显式开放；执行检查使用 `list.includes('*') || list.includes(value)`。
  - `guardrail-x402`：
    - `checkScoping` 支持四状态；`requireScoping` 为 true 或 `NODE_ENV === 'production'` 时未配置维度 fail-closed 拒绝；`['*']` 为显式开放；`policyScoped` 标记是否配置。
  - 更新 `SECURITY_INVARIANTS.md` INV-003。

- **修改文件**
  - `contracts/solidity/src/SmartAccount.sol`
  - `packages/chain-eth/src/smart-account.js`
  - `packages/guardrail-x402/src/index.js`
  - `SECURITY_INVARIANTS.md`

- **对应测试**
  - `packages/guardrail-x402/test/security-scoping.test.js`（4 个用例）
  - `packages/chain-eth/test/security-whitelist.test.js`（5 个用例，含 1 个 P1-4 模型断言）
  - Solidity 合约测试：本地无 `forge`，**未执行**（环境缺口，需 CI 验证）。

- **测试结果**
  - `guardrail-x402`：**65 tests，65 pass，0 fail**（含任务 2 `security-shared-ledger.test.js` 5 个）。
  - `chain-eth`：**97 tests，89 pass，8 fail**；8 个失败均为基线中的陈旧 `SmartAccount.json` artifact 问题（名单与基线完全一致），新增 5 个用例全部通过。
  - `agent-keys`：176 pass。
  - `chain-sol`：7 pass。
  - guardrail 示例 6 个全通过。

- **残余风险**
  - Solidity 改动未在本机编译/测试，必须以 CI 的 `forge test` 结果为准。
  - `guardrail-x402` 未配置白名单在非 production 环境仍保持 legacy 放行（为向后兼容）；生产部署必须设置 `NODE_ENV=production` 或显式 `requireScoping: true`。
  - Solidity 地址哨兵 `address(1)` 为保留值；若已有白名单包含 address(1) 需迁移。

---

## P1-4：EVM 与 Solana 安全约束不对称

- **问题描述**
  - EVM SmartAccount 具备链上硬强制（单笔/滚动日累计、会话过期、白名单、nonce、防自我提权）。
  - Solana `aegis-chain-sol` 只有密钥派生与 ed25519 签验，没有 Program/PDA 级额度或白名单约束；所有限制都是链下软约束。
  - 原 SDK 未提供机器可读的保护等级，容易被展示成等价保护。

- **源码位置**
  - `packages/chain-eth/src/smart-account.js`
  - `packages/chain-sol/src/sol.js`
  - `docs/security/CHAIN-ENFORCEMENT-MATRIX.md`

- **修复方案**
  - `aegis-chain-sol` 新增导出 `CHAIN_SECURITY_MODEL`：`enforcementLevel: 'off-chain-soft'`, `onChainHardLimits: false`, `onChainWhitelist: false`, `onChainReplayProtection: false`。
  - `aegis-chain-eth` 新增导出 `CHAIN_SECURITY_MODEL`：`enforcementLevel: 'on-chain-hard'`, `onChainHardLimits/onChainWhitelist/onChainReplayProtection: true`。
  - 新增 `docs/security/CHAIN-ENFORCEMENT-MATRIX.md`，逐项对比两条链的链上硬约束/链下软约束及 Solana Program/PDA 未来方向。
  - 两个包 `index.js` 均导出该模型。

- **修改文件**
  - `packages/chain-sol/src/sol.js` / `packages/chain-sol/src/index.js`
  - `packages/chain-eth/src/smart-account.js` / `packages/chain-eth/src/index.js`
  - `docs/security/CHAIN-ENFORCEMENT-MATRIX.md`
  - 任务 5 新增：`contracts/solana/aegis-guard/{Cargo.toml,Cargo.lock,src/state.rs,src/policy.rs,src/lib.rs}`、`contracts/solana/.gitignore`

- **任务 5 补充（Solana Program/PDA 源码 + Rust 单元测试，未部署）**
  - 新增 `aegis-guard` Solana Program：session PDA `["session", session_id]` + vault token PDA `["vault", session_id]`；指令 `InitializeSession` / `ExecuteTransfer` / `RevokeSession` / `FreezeSession` / `ResumeSession` / `OwnerWithdraw`；链上强制 per-tx/daily（UTC 日桶）/过期/撤销/冻结/nonce/白名单 fail-closed（`allow_any_recipient=true` 显式开放）与 SPL Token 转账 CPI；仅 owner 可管理，agent 调管理指令拒绝；仅验证 ed25519 交易签名，不做 ML-DSA。
  - **未完成/诚实边界**：未用 `cargo-build-sbf` 构建 SBF `.so`，未运行 `solana-program-test`/validator 端到端 CPI 测试，未部署；Program ID 为占位值；`CHAIN_SECURITY_MODEL` 保持 `off-chain-soft`，新增 `programSource`/`programDeployed:false` 字段，P1-4 仍打开。

- **对应测试**
  - `packages/chain-sol/test/security-model.test.js`（1 个用例）
  - `packages/chain-eth/test/security-whitelist.test.js` 中的 P1-4 断言
  - `contracts/solana/aegis-guard`（Rust `cargo test`：23 个用例，19 policy + 3 instruction + `test_id`）

- **测试结果**
  - `chain-sol`：**7 tests，7 pass，0 fail**（模型断言仍为 `off-chain-soft`）。
  - `chain-eth` 新用例通过（见上）。
  - Rust `aegis-guard-solana`：**23 tests，23 pass，0 fail**（纯逻辑/指令编码/PDA 确定性；未做 runtime E2E）。

- **残余风险**
  - Solana Program 尚未 runtime 端到端验证、未部署，`CHAIN_SECURITY_MODEL` 仍为 `off-chain-soft`；若链下服务失陷，当前 Solana 路径仍没有已生效的最后一道链上防线。
  - 调用方/UI 必须实际读取 `CHAIN_SECURITY_MODEL` 展示保护等级，否则仍可能误述。
  - 部署前需替换占位 Program ID、构建 SBF、跑 validator/program-test 集成测试与独立安全评审；Program 不处理根身份绑定。

---

## P1-5：审计日志完整性（事件标识、顺序、失败策略、多实例与截断检测）

- **问题描述**
  - 审计事件缺少唯一 ID（`eventId`）与链内序号（`seq`），无法区分重复事件或检测乱序。
  - 事件缺少稳定的 `agentId` / `authorizationId` / `txId` / `eventType` 字段；`server.js` 的 `recordAudit` 只带 `accountId` / `sessionId` / `txHash`。
  - 落盘失败在 `recordAudit` 的 `catch {}` 中被静默吞掉，内存链尾仍已推进，调用方无法得知审计缺失。
  - 文件追加注释明确“多进程并发不在支持范围”，多实例写同一 `AUDIT_LOG_FILE` 会断链。
  - `verifyAuditHashChain` 对尾部删除返回 `ok:true`（既有测试契约）；本地无 checkpoint，依赖外部收集游标/链上锚定才能发现截断，且 `verifyAuditAgainstAnchors` 把锚覆盖数大于本地数一律当作合法轮转 `dropped`（信息性）。
  - 撤销/冻结等关键权益操作（`SmartAccount` 内存模型）无审计钩子；`server.js` 无对应 MCP 工具。
  - `AUDIT_SCHEMA` 的键集合被既有测试严格断言，不能直接塞入新字段破坏兼容。

- **源码位置（修复前）**
  - `mcp-server/src/audit-log.js`：`recordAudit()` 无 eventId/seq、写盘 `catch {}` 吞错、仅单进程内存链尾
  - `mcp-server/src/audit-anchor.js`：`verifyAuditAgainstAnchors()` 无严格尾部截断选项
  - `mcp-server/src/server.js`：`recordAudit(...)` 调用缺 `agentId` / `authorizationId` / `txId` / `eventType`，关键操作前无审计可写预检
  - `packages/chain-eth/src/smart-account.js`：`registerSession/revokeSession/pause/resume/freeze/unfreeze/emergencyReduceLimit` 无审计回调

- **攻击条件**
  - 攻击者删除/截断审计文件尾部、插入或重排记录、重算整链后篡改事件。
  - 调用方重试同一关键操作导致重复审计事件，或两个进程同时写同一日志文件。
  - 磁盘满/权限错误时审计静默丢失，但授权/交易继续进行。
  - 审计者需要按 Agent/授权/交易维度追溯责任。

- **实际影响**
  - 责任链缺失：无法唯一标识事件，无法按 agent/授权/交易关联。
  - 审计失败时关键资金操作仍继续，形成审计盲区。
  - 多实例部署下日志断链或互相覆盖链尾。
  - 尾部删除在本地的校验中不可见。

- **修复方案**
  - `audit-log.js`：
    - 新增独立事件字段 `AUDIT_EVENT_FIELDS` / `validateAuditEvent()`（保持 `AUDIT_SCHEMA` 键集合不变）：`eventId`、`eventType`、`agentId`、`authorizationId`、`txId`、`instanceId`。
    - `recordAudit` 自动注入 `eventId`（UUID；可由调用方传入用于幂等重试）、`seq`（链内严格 +1）、`timestamp`、`instanceId`；保留字段（`seq/prevHash/hash/timestamp/instanceId`）由写入器控制，调用方不能覆盖。
    - 重复事件：内存 `eventId` 集合 + 显式传入时跨卷磁盘扫描；重复 → 抛 `AuditError(AUDIT_DUPLICATE_EVENT)`，不追加、不推进链。
    - 写失败：`mkdirSync`/锁/追加失败均抛 `AuditError(AUDIT_WRITE_FAILED)`；失败不进入内存环、不推进 `chainLastHash/lastSeq`；尾行损坏时响亮告警并从新链头续写（保留旧轮转容错契约，校验器仍报告损坏）。
    - 多实例统一写入：以原子 `mkdir` 目录锁（`${file}.lock`，含超时与陈旧锁清理）串行化同一 `AUDIT_LOG_FILE` 的追加；锁内重读当前/旧卷文件尾取得 `prevHash/seq` 后续链；断电/崩溃遗留锁超时回收。多实例一致性依赖共享文件系统的原子 `mkdir`。
    - `checkpoint` sidecar：`${file}.checkpoint` 记录最新 `{seq, tailHash, eventId, instanceId}`（追加成功后写入）；新增 `verifyAuditIntegrity(file, opts)` 跨 `.1`+当前卷逐行校验 hash/prevHash/seq/eventId，并与 checkpoint / `expectedTailHash` / `expectedCount` 比对，检测修改、中间/尾部删除、插入、重排、重复事件、序号乱序。legacy `verifyAuditHashChain` 的既有尾部删除语义保持不变。
    - 失败策略：导出 `AUDIT_FAILURE_POLICY`、`isCriticalAuditEvent()`、`assertAuditWritable()`；关键操作在副作用前可预检，审计不可用即停止；`AUDIT_REQUIRE_DURABLE=1` 时未配置 `AUDIT_LOG_FILE` 也拒绝关键操作。
  - `audit-anchor.js`：`verifyAuditAgainstAnchors({..., strictTail })` 新增严格模式，把 `entryCount > trail.count` 判为尾部截断告警；默认 `false` 保持合法轮转 `dropped` 语义。
  - `server.js`：
    - `smart_account_setup` 部署/注册会话前、`smart_account_execute` 广播前调用 `assertAuditWritable()`（fail-closed，返回 `AUDIT_WRITE_FAILED`/`AUDIT_FILE_REQUIRED`）；任务 6 的 `smart_account_revoke_session` / `smart_account_freeze` / `smart_account_unfreeze` 广播前同样调用。
    - 任务 6 新增刹车工具：`smart_account_revoke_session`（owner 或 emergency）、`smart_account_freeze`（仅 emergency）、`smart_account_unfreeze`（仅 owner，冷却期返回 `CooldownActive`）。非 local profile 拒绝工具参数私钥（T3.3），签名地址必须匹配账户登记角色地址，否则 `SIGNER_ROLE_MISMATCH` 广播前拒绝；完成/失败均记审计事件（`session.revoke` / `account.freeze` / `account.unfreeze`，含 `txId`/`authorizationId`）；`serializeEntry` 持久化 `revoked/revokedAt/revokedBy/revokeTxHash`。
    - 全部 `recordAudit` 调用补齐 `eventType`（`authorization.register` / `transaction.preview` / `transaction.execute` / `query.exposure` / `policy.change`）、`agentId`、`authorizationId`（sessionId）、`txId`（交易哈希或 null）。
  - `packages/chain-eth/src/smart-account.js`：
    - `createSmartAccount({..., audit})` / `SmartAccount` 新增可选审计钩子；`registerSession`、`revokeSession`、`pause`、`resume`、`freeze`、`unfreeze`、`emergencyReduceLimit` 在状态变更**前**调用审计（回调抛错 → 操作不生效，fail-closed），事件带 `agentId/authorizationId/txId/eventType/actor`。

- **修改文件**
  - `mcp-server/src/audit-log.js`
  - `mcp-server/src/audit-anchor.js`
  - `mcp-server/src/server.js`
  - `packages/chain-eth/src/smart-account.js`

- **对应测试**
  - `mcp-server/test/audit-integrity-p1-5.test.js`（14 个攻击/验收用例）：字段/链、重复事件（含重启跨磁盘查重）、写失败不推进链与预检、修改、删中间、删尾部（legacy 兼容 + checkpoint 检测）、插入、重排、重算整链但 seq 乱序 / eventId 重复、两进程并发写 24 条一致、跨进程并发重复 eventId 只落一条、外部锚定 strictTail 截断、灾难恢复备份→损坏→恢复、轮转跨卷完整性。
  - 既有审计回归：`audit-hashchain.test.js`（11）、`audit-collector.test.js`（16）、`audit-anchor.test.js`（21）、`metrics-sprint7.test.js` 轮转用例；四个审计文件合计 **62 tests / 62 pass**（含新增 14），加轮转集成共 **73/73 pass**。
  - `packages/chain-eth/test/security-audit-hook.test.js`（2 个用例）：授权/撤销/冻结/暂停事件字段完整；审计回调失败时撤销/冻结/暂停不生效。
  - 任务 6 `mcp-server/test/mcp-smart-account-brakes.test.js`（7 个用例）：工具注册；错误角色 key 广播前拒绝；freeze 成功 + 链上 frozen=true + 审计完成事件 + owner 立即 unfreeze 返回 `CooldownActive` + 错角色 owner key 拒绝；owner revoke 链上 revoked=true + 审计；emergency revoke 成功；审计不可用时广播前拒绝；`serializeEntry` 持久化 revoked 元数据。
  - 任务 9 `mcp-server/test/mcp-brake-approval.test.js`（8 个用例）：生产 preflight 配置枚举与强制策略；callerToken 认证不泄露 token；独立审批签名绑定 action/accountId/contractAddress/actor/sessionId/nonce/expiresAt、过期/TTL/错审批人/审批人等于 owner 或 emergency/重放；freeze 缺/错 token/审批广播前拒绝；合法 freeze 成功 + 审计 callerId/approvalNonce + 重放拒绝仅 1 次成功审计；revoke 审批 sessionId/actor 错配拒绝 + 合法成功；生产严格启动缺刹车配置拒绝启动。

- **测试结果**
  - 任务 10 补充：`pause` / `resume` / `emergencyReduceLimit` MCP 工具补齐（同一 `callerToken` + 独立审批人签名 + 审计/角色签名包装；reduce 审批绑定 `sessionId` + `maxPerTx`/`maxDaily` params；新增 2 测试至 `mcp-brake-approval.test.js` 10/10）。
  - 任务 12 补充：审批 nonce 持久化/共享存储 `brake-nonce-store.js`（`MCP_BRAKE_NONCE_STORE_FILE` SQLite `BEGIN IMMEDIATE` 唯一消费 + 过期清理 + fail-closed；生产严格 preflight 强制要求）；新增 1 测试（`mcp-brake-approval.test.js` 11/11）；同机/共享卷多实例与重启防重放。
  - 任务 13 补充：跨主机 Redis approval nonce 存储 `MCP_BRAKE_NONCE_STORE_REDIS_URL`（服务端 Lua 单 key ZSET：`ZREMRANGEBYSCORE '-inf' now` + `ZADD NX expiresAt nonce` + 最新过期时间 `PEXPIREAT`，返回 `OK`/`REPLAYED`；`ioredis` 懒加载、连接失败/异常/非预期响应一律 `APPROVAL_STORE_UNAVAILABLE` fail-closed；`consumeBrakeApprovalNonce`/`authorizeBrakeCall` 改异步并接入 6 个处理器；生产 preflight 要求 file/redis URL 恰好配置其一、非法 URL 拒绝、错误不回显 URL）；新增 `mcp-brake-nonce-redis.test.js` 4 测试，并用 fengari 真实 Lua VM + 内存 Redis 模拟器验证脚本语义、真实 ioredis 连接不可达验证 fail-closed；**未连接真实 Redis 服务/集群/哨兵**。
  - 任务 14 补充：`isBrakeProtectionRequired` 默认恒为 true（含 local），新增 `isLegacyBrakeLocalOptIn` 仅当 `profile=local`、显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1`、非 production/strict、未强制 `MCP_BRAKE_REQUIRE_APPROVAL=1` 且未配置任何保护 env 时允许 legacy 单控；`mcp-smart-account-brakes.test.js` 显式 opt-in 保留工具本体测试；`mcp-brake-approval.test.js` 新增 handler 用例验证默认 local 无配置被拒（CALLER_AUTH_NOT_CONFIGURED，链上未冻结）与显式 opt-in 后 legacy 可用。
  - 任务 15~17 补充（`mcp-brake-approval.test.js` 16/16、`local-chain.mjs` 时间推进方法）：transport 鉴权模式（`MCP_BRAKE_CALLER_AUTH_MODE=transport`，缺 provider 启动失败、provider 未认证/异常 fail-closed、拒绝工具参数 callerToken、成功审计 callerId、production preflight 不要求 token）；单进程每调用方固定窗口限流（`BRAKE_RATE_LIMITED`）与审批人/callerToken 轮换重叠（旧值可用、移除后拒绝、旧审批人禁止为 owner/emergency）；本地 EVM 链 `evm_increaseTime`/`evm_mine` 推进 1h 冷却后 `resume`/`unfreeze` 成功并回读链上状态与审计；任务 18 评估 `node:sqlite` experimental（隔离 fail-closed 同机参考适配器、Node ≥22.5、CI 22.x/24.x）。
  - `mcp-server` 审计/轮转 + 刹车工具相关：**105 tests，105 pass，0 fail**（原 78 + 任务 6 7 + 任务 9/10 10 + 任务 12 1 + 任务 13 4 + 任务 14 1 + 任务 15 2 + 任务 16 1 + 任务 17 1）。
  - `packages/chain-eth`：**111 tests，111 pass，0 fail**（含 P1-5 2 + 任务 3 `security-broadcast-audit.test.js` 4 + 任务 4 `security-root-identity.test.js` 5 + 任务 19 `security-root-binding.test.js` 3；重建 artifact 后基线失败消除）；Solidity 全量 **122/122 pass**（含任务 4 `RootIdentityRegistryTest` 11 + 任务 19 `RootBoundSmartAccountTest` 14）。
  - `mcp-server` 全量：**309 tests，309 pass，0 fail**（含 P1-5 14 + 任务 3 `audit-production-config.test.js` 5 + 任务 6 `mcp-smart-account-brakes.test.js` 7 + 任务 9/10/12/14~17 `mcp-brake-approval.test.js` 16 + 任务 13 `mcp-brake-nonce-redis.test.js` 4）；root Node 全量 **881/881 pass**（含任务 11 根目录 CI pin 测试 1 与任务 19 根绑定 3）。
  - **任务 11 CI 工具链**：`.github/workflows/ci.yml` 固定 Foundry v1.11.0 + solc 0.8.24 + Node 22.x/24.x（`node:sqlite` 需 ≥22.5）+ Rust 1.101.0 `cargo test --locked`；`security/**` 分支触发；CI 改跑全量 `npm test`；新增 `test/ci-toolchain-pins.test.js` 防回退。**未实际触发 GitHub Actions**，首次真实 CI 运行仍需确认 runner 工具链拉取与 Linux 编译。

- **残余风险**
  - 多实例锁依赖共享文件系统原子 `mkdir`；不保证 NFS/对象存储等弱一致语义下的正确性，且串行写会限制吞吐；更适合作为单机/共享卷参考实现，生产建议改为集中式 append-only 存储（DB/Redis/日志服务）适配器。
  - 本地 `.checkpoint` 与审计文件同目录，拥有目录写权限的攻击者可同时删除/改写二者；真正防截断仍需外部锚定（`AuditAnchor.sol` 服务默认关闭需显式开启）或集中收集器持久化游标（`stale` 检测）。
  - `strictTail` 需由部署方在“关闭轮转/保留完整历史”时开启；默认开启会与 `AUDIT_LOG_MAX_BYTES` 轮转冲突。
  - `AUDIT_REQUIRE_DURABLE=1` 默认未开启；未设 `AUDIT_LOG_FILE` 时默认仍只写内存+stderr（向后兼容），生产必须显式配置。
  - ~~`mcp-server` 当前未暴露 revoke/freeze MCP 工具~~ → **任务 6 已关闭**：新增 `smart_account_revoke_session`/`smart_account_freeze`/`smart_account_unfreeze`，复用已注入审计的 `ChainConnection` 并在广播前做 `assertAuditWritable()` + 角色签名校验。**任务 3 补充**：`ChainConnection` 7 个链上特权操作（register/revoke/pause/resume/freeze/unfreeze/emergencyReduceLimit）已改为广播前写审计（sink 抛错/返回 ok:false 即拒绝广播，fail-closed），`server.js` 恢复的连接已注入 `recordAudit`；生产启动增加 `assertAuditProductionReady`（`NODE_ENV=production` 或 `AUDIT_PRODUCTION_STRICT=1` 缺项拒绝启动）。
  - 任务 6 残余：MCP server 仍是受信运维通道（任何能调用工具的客户端都能触发服务端持有 owner/emergency 签名，未加独立调用方认证/二次审批）；`pause`/`resume`/`emergencyReduceLimit` 尚无 MCP 工具入口；`AUDIT_CHECKPOINT_WRITE_FAILED` 语义不变。**任务 9 部分关闭**：新增 `mcp-server/src/brake-approval.js`，特权工具在非 local/配置保护 env/生产严格模式下必须提供 `callerToken`（匹配 `MCP_BRAKE_CALLER_TOKEN`，常量时间比较）与独立审批人的单次 EIP-191 签名审批（绑定 action/accountId/contractAddress/actor/sessionId/nonce/expiresAt；审批人地址不得等于 owner/emergency；TTL 默认 5 分钟上限 1 小时；nonce 防重放；审计/响应记录 callerId/approvalNonce）；生产严格启动 preflight 缺 `MCP_BRAKE_APPROVER_ADDRESS` 或 `MCP_BRAKE_CALLER_TOKEN` 拒绝启动。残余：已用 nonce 仅存进程内存（多实例需共享 nonce 存储）；callerToken 经工具参数传递（HTTP/网关部署应改用 mTLS/transport 鉴权）；审批人密钥托管/审批 UI/轮换未部署；本地 local 无保护 env 时仍保留 legacy 单控（开发模式）；**任务 10 已补齐** `smart_account_pause` / `smart_account_resume` / `smart_account_emergency_reduce_limit` 工具入口（同一认证+审批+审计包装；reduce 审批绑定 sessionId 与 maxPerTx/maxDaily params；提高上限由合约 `SelfEscalationRejected` 拒绝）；**任务 12/13 已补**审批 nonce 共享存储：`MCP_BRAKE_NONCE_STORE_FILE`（SQLite 同机持久化）与 `MCP_BRAKE_NONCE_STORE_REDIS_URL`（跨主机 Redis Lua ZSET 原子唯一消费 + 过期清理 + 键 TTL + fail-closed），生产严格 preflight 要求二者恰好配置其一；残余为真实 Redis 服务/集群集成与持久化/故障切换演练未验证、callerToken 经工具参数（HTTP/网关应改 mTLS/transport 鉴权）、审批限流/审批人密钥托管/审批 UI/轮换未部署；**任务 14 已补**：默认所有 profile（含 local）强制认证+审批，仅显式 `MCP_BRAKE_ALLOW_LEGACY_LOCAL=1` 且满足本地条件时才回退 legacy 单控（且无上述存储配置时退回进程内存）；**任务 15~18 已补**：可插拔 transport 鉴权 provider 接口（真实 HTTP/mTLS 网关未实现）、单进程限流（分布式限流未实现）、审批人/callerToken 轮换重叠 env（HSM 自动轮换未接）、冷却结束成功路径本地链时间推进集成测试、`node:sqlite` experimental 评估；残余仍包括真实 Redis 集群、真实 mTLS 网关/分布式限流/审批人密钥托管与审批 UI、外部安全评审。
  - `AUDIT_CHECKPOINT_WRITE_FAILED` 发生时事件已持久化（`persisted:true`），调用方会收到错误但文件已包含该记录；需按错误详情与重试幂等键处理。
