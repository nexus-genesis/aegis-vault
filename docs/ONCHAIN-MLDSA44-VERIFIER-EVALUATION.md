# 链上 ML-DSA-44 验签器评估

- 日期：2026-12-04
- 状态：评估完成，未实施
- 关联：`IIntentVerifier.sol`、`EcdsaIntentVerifier.sol`、`SECURITY_INVARIANTS.md` §3/§4.3
- 结论摘要见 §0；决策门槛见 §8

## 0. 结论摘要（TL;DR）

**当前不建议在主网直接部署纯 Solidity 的 ML-DSA-44 链上验签器。** 理由：

1. **成本**：标准 ML-DSA-44 纯 Solidity 验签约 **1.2M–9.7M gas/次**（实现差异很大），
   另加约 **60k gas** 的 calldata（2420B 签名 + 1312B 公钥）；ECDSA `ecrecover` 约 3k gas。
2. **合约大小**：EIP-170 限制 24,576B，纯 Solidity lattice 验签器很可能接近或超过上限，
   必须做库拆分/Yul 优化，且**必须原型实测**，不能凭估算上线。
3. **标准化 precompile 尚未上线**：EIP-8051（4,500 gas）与 EIP-8355（6,500–13,500 gas）
   仍是草案，不能作为近期方案。
4. **一个先决缺口**：现有 JS 方案 `ml-dsa-44` 签的是 `JSON.stringify(payload)`，
   而链上 `IIntentVerifier` 验的是 **EIP-712 digest**。链上验签必须先定义
   "对 digest 签名" 的方案变体（建议 `ml-dsa-44-digest`），否则签名不可复用。

**建议路线**：短期保留"链下 PQC 验签 + 链上 ECDSA 锚"；并行做 verify-only 原型，
在目标 L2 上实测 gas 与字节码大小；以 §8 的门槛决定是否新部署。

## 1. 背景与范围

Phase 2–4 已把签名方案抽象出来：

- 会话记录 `signatureScheme`（`ecdsa-secp256k1` | `ml-dsa-44`）；
- 链上 `IIntentVerifier.verify(bytes32 digest, bytes signature)` 提供可插拔验签接口；
- 但链上**仍只有 secp256k1**，`SmartAccount` 未接入 verifier，PQC 验签只在链下执行。

本评估回答一个问题：**是否/何时把 ML-DSA-44 验签搬到链上，以及需要什么条件。**

不在范围内：实际实现完整的 lattice 验签器、修改 `SmartAccount`、发布新合约。

## 2. 现有约束（代码事实）

| 约束 | 事实 | 影响 |
|---|---|---|
| 合约不可升级 | `SmartAccount` 无代理，切换验签器 = 新部署 | 一旦上线，方案/接口需一次定对 |
| 验签接口 | `verify(bytes32 digest, bytes signature)`，verifier 绑定单一 signer | 无法直接传 1312B 公钥，需要扩展或封装 |
| 会话存储 | 目前存 `agentEvmAddress` / `agentPublicKey`（hex，最长 2624 字符） | 链上存完整 PQC 公钥成本高（约 41 个 slot） |
| 现有链上验签 | `ecrecover` + EIP-2 low-S | 与 ML-DSA 的输入/编码完全不同 |
| 参数集 | ML-DSA-44：pk 1312B / sk 2560B / sig 2420B | calldata 与内存开销的基线 |

## 3. 成本模型

### 3.1 calldata 下限

以非零字节 16 gas 估算：

| 数据 | 大小 | 约 gas |
|---|---|---|
| ML-DSA-44 签名 | 2,420 B | ~38.7k |
| ML-DSA-44 公钥 | 1,312 B | ~21.0k |
| **合计** | **3,732 B** | **~59.7k**（零字节多时更低） |

如果公钥在注册时上链存储（1312B ≈ 41 个 32B slot），注册一次性成本约
**0.8M+ gas**（20k/slot），之后每次执行可只传签名；两种取舍需按调用频率决定。

### 3.2 验签计算

公开数据（不同实现/口径差异较大，均需原型复核）：

| 方案 | 单次验签 gas | 说明 |
|---|---|---|
| ECDSA `ecrecover`（现状） | ~3k | 预编译 |
| ML-DSA-44 纯 Solidity（优化实现） | ~1.2M | 论文口径（FIPS 标准、SHAKE） |
| ML-DSA-44 纯 Solidity（PKContract 口径） | ~9.7M | EIP-7885 对比表口径 |
| 上述 + NTT 预编译（EIP-7885） | ~7.6M | 仅省 ~22% |
| EIP-8051 precompile（草案） | 4,500 | 需 20,512B 预展开公钥，未上线 |
| EIP-8355 precompile（草案） | 6,500 | 标准编码，未上线 |

因此今天可落地的区间是 **约 1.3M–9.8M gas/次**（含 calldata），具体取决于实现。

### 3.3 与现状对比

- 相对 ECDSA，单次执行成本高 **约 40–3000 倍**；
- 对高频 agent 操作不可接受；对低频、高价值操作（如大额提现、治理动作）可能可接受；
- L2 的 gas 单价可显著降低绝对费用，但仍受 L2 calldata/DA 成本约束。

## 4. 合约大小风险

- EIP-170：部署字节码 ≤ **24,576B**。
- ML-DSA 验签包含 SHAKE256、NTT、采样/拒绝循环与编码检查，纯 Solidity 实现通常很大；
  公开实现多在 20KB+ 量级，**是否超限必须用目标编译器实测**。
- 缓解手段：
  1. 拆成外部 `library`（每个库仍需 ≤24KB；每次 `DELEGATECALL` 约 2.6k gas 额外开销）；
  2. Yul/assembly 手写热点（NTT、SHAKE）；
  3. 独立 stateless verifier 合约 + `STATICCALL`（同样受 24KB 限制）；
  4. 等待 precompile（最彻底）。
- 不能依赖 EIP-7907（更大合约）——仍是提案，未上线。

## 5. 若实施：集成设计

### 5.1 先决条件：digest-mode 方案变体

链上验的是 `hashIntentDigest(...)` 的 32 字节结果。建议新增：

- 方案 id：`ml-dsa-44-digest`（或 `ml-dsa-44` v2）；
- 签名消息：32 字节 EIP-712 digest（digest 已含 chainId + verifyingContract 域分离）；
- JS 端新增对应签名/验签路径，与链上逐字节一致；
- 保留现有 `ml-dsa-44`（JSON payload）用于链下场景，避免破坏现有调用方。

### 5.2 公钥绑定与 calldata 布局

`IIntentVerifier` 目前不接收公钥。两种可选：

1. **扩展接口**（推荐，随新部署一起做）：
   `verify(bytes32 digest, bytes calldata signature, bytes calldata publicKey)`
2. **保持接口**：`signature = abi.encode(sig, pk)`，verifier 解包并校验
   `keccak256(pk) == boundPkHash`；verifier 构造时绑定 **pk 哈希**，而不是完整 pk。

会话侧建议存 `agentPqcKeyHash`（32B），而不是完整 1312B 公钥；执行时由调用方携带公钥，
合约校验哈希一致后交给 verifier。

### 5.3 失败语义

- 长度/编码非法、公钥哈希不匹配、验签失败 → 返回 `false`，不 revert；
- 保持与 `EcdsaIntentVerifier` 相同的"fail closed、不抛异常"约定；
- 对签名长度设上限，避免 gas griefing。

## 6. 安全边界（必须写进文档的事实）

1. **不是完整抗量子账户**：owner / emergency 仍是 ECDSA；只把 agent 路径改成 PQC，
   账户整体仍受量子攻击威胁。真正的抗量子需要 owner/治理路径也迁移。
2. **链上只认会话登记的公钥哈希**：`registerSession` 必须由 owner 授权登记，
   否则攻击者可替换 PQC 公钥。
3. **域分离**：对 EIP-712 digest 签名，天然绑定 chainId + verifyingContract，
   跨链/跨账户重放不可行。
4. **编码严格性**：FIPS 204 验签是确定性的，但仍应拒绝非规范编码，避免实现差异。
5. **gas 上限**：单次验签消耗高，需在账户层设置 gas 预算/限额，避免被诱导执行昂贵验签。

## 7. 方案对比

| 方案 | 单次成本 | 合约大小 | 安全强度 | 工程复杂度 | 结论 |
|---|---|---|---|---|---|
| A. 纯 Solidity ML-DSA + 新部署 | 1.3M–9.8M gas | 高风险（近/超 24KB） | 高（标准 PQC） | 高 | 仅在 L2/低频高价值场景考虑 |
| B. 等 EIP-8051/8355 precompile | 4.5k–13.5k gas + calldata | 无 | 高 | 低（等协议） | 最优，但时间不可控 |
| C. 链下 PQC + 链上 ECDSA 锚（现状） | ~3k gas | 无 | 中（锚是 ECDSA） | 低 | 近期默认 |
| D. zk proof of ML-DSA verify | ~200k–400k gas 验证 | 低 | 高 | 很高 | 中期备选，需 prover 基础设施 |
| E. PQC 哈希锚定（仅审计） | ~30k gas | 无 | 低（非密码强制） | 低 | 只适合可观测性，不作为授权 |

## 8. 决策门槛

只有同时满足以下条件才建议链上部署纯 Solidity 方案：

1. 目标链上实测：单次验签（含 calldata）**≤ 2M gas**；
2. 部署字节码 **≤ 24,576B**（或库拆分后每个合约均满足）；
3. 目标场景的调用频率与单次价值能覆盖成本（给出月度成本模型）；
4. `ml-dsa-44-digest` 的 JS/合约 golden vector 双向一致；
5. 安全评审通过（公钥绑定、域分离、fail-closed、gas 上限）。

若任一不满足：保持方案 C，等待 EIP-8051/8355 或 zk 路径成熟。

## 9. 原型计划（若批准）

1. 新建 `contracts/solidity/src/MlDsa44IntentVerifier.sol`（verify-only，不接 `SmartAccount`）；
2. 以 NIST FIPS 204 测试向量 + 本仓 golden digest 做 forge 测试；
3. 用 `forge snapshot` 记录 gas；用 `forge build --sizes` 记录字节码大小；
4. 在目标 L2 测试网跑端到端（注册 → 执行 → 失败路径）；
5. 产出实测报告，按 §8 门槛决策。

## 10. 参考

- EIP-8051: Precompile for ML-DSA signature verification（草案，2025-10-15）
- EIP-8355: ML-DSA precompiles with standard encodings（草案）
- EIP-7885: Precompile for NTT operations（对比表：ML-DSA 纯 Solidity ~9.7M gas）
- arXiv 2611.08108: *Post-Quantum Authentication of IoT Data on Ethereum*（ML-DSA-44 ~1.2M gas；
  Keccak 变体 ~0.85M；EIP-8051 4,500 gas）
- EIP-170: 合约字节码 24,576B 上限
- 本仓：`contracts/solidity/src/IIntentVerifier.sol`、`EcdsaIntentVerifier.sol`、
  `SECURITY_INVARIANTS.md` §3/§4.3
