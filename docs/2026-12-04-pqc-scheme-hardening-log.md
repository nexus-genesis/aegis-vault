# PQC 方案化与可升级验签改造日志（2026-12-04）

## 1. 任务背景与目标

围绕 PQC 根身份、链上 Smart Account 与跨链派生的一致性，落实此前评审确定的调整方案
（Phase 1–6），目标是：

1. 固化 v1 链地址派生输出，避免后续改动造成地址漂移；
2. 让密钥信封与会话显式携带签名方案（`ml-dsa-44` / `ecdsa-secp256k1`），未知方案 fail-closed；
3. 消除"有 EVM 地址时 Dilithium 被静默忽略"的隐式分派；
4. 提供可插拔验签器接口，为未来链上 PQC 验签留出升级路径；
5. 纠正文档中"PQC 派生地址 = 链上认证"的误读；
6. 统一正式包的版本与内部依赖范围。

## 2. 提交记录

| 提交 | 说明 | 变更规模 |
|---|---|---|
| `402606f` | `feat(pqc): scheme metadata, signature-scheme registry, verifier interface, docs` | 23 files, +999 / −36 |
| `08cbda8` | `chore(release): coordinated minor version bump for published packages` | 13 files, +53 / −52 |

推送结果：`e034b5f..402606f`、`402606f..08cbda8`，远端 `main` 与本地一致。

## 3. 变更明细

### Phase 1 — 链地址派生 v2 与 v1 golden

- `packages/chain-adapters/src/registry.js`
  - v2 核心函数只接受 **32 字节 root seed**；
  - 新增 `deriveChainDomainSeed` / `deriveChainAddressV2` / `deriveChainAddressesV2`；
  - 新增 `deriveChainAddressV2FromPQC` / `deriveChainAddressesV2FromPQC`，先用
    `@noble/hashes/sha2.js` 的 `sha256` 归一化真实 PQC 私钥（2560B）。
- `packages/chain-adapters/test/registry.test.js`
  - 新增 **v1 golden 快照**，固定真实 ML-DSA-44 私钥 `0x11×32` 的三个地址：
    - nexus `ng11pC4AA2hskEcBu6odtVz5i1EFW1erg4g7bEFJfKvP4BA7DwWTp`
    - eth `0x2A823EB225c18f99A61EF77aDcd9B4763f9B55fC`
    - sol `HGdSLN1pKAc97yKHCsLS6ZgQA9x4FPRcJDR66qJHs1n2`
  - 覆盖 v2 输入长度校验、FromPQC 归一化一致性、rotation version 与格式校验。
- `packages/chain-adapters/package.json`：新增运行时依赖 `@noble/hashes`、开发依赖
  `@noble/post-quantum`。

### Phase 2 — 签名方案元数据

- `packages/agent-keys/src/pqc.js`
  - 新增 `PQC_SCHEME_ID = 'ml-dsa-44'`、`PQC_SCHEME_VERSION = 1`、`KNOWN_PQC_SCHEMES`；
  - `getPQCInfo()` 保留 `algorithm: 'Dilithium2'`，新增 `schemeId` / `schemeVersion`。
- `packages/agent-keys/src/encryption.js`
  - 信封 v2 的 `metadata` 写入 `schemeId` / `schemeVersion`，并纳入 AAD；
  - 解密时未知方案/不支持版本抛 `UNKNOWN_SCHEME`，在派生密钥材料前 fail-closed；
  - 兼容路径：v1 信封与"无方案字段的旧 v2 信封"仍可解密；
  - `getEncryptionInfo()` 暴露 `schemeAwareMetadata` 与 `keySchemes`。
- `packages/chain-eth/src/smart-account.js`
  - `registerSession` 记录 `signatureScheme`；
  - 默认推断：有 EVM 地址取 `ecdsa-secp256k1`，否则 `ml-dsa-44`。

### Phase 3 — 方案注册表与显式分派

- 新增 `packages/chain-adapters/src/signature-schemes.js`
  - 注册表 `SIGNATURE_SCHEMES`：`ecdsa-secp256k1`（EIP-712 摘要签名）、
    `ml-dsa-44`（JSON 载荷签名，真实 `@noble/post-quantum` 验签）；
  - `getSignatureScheme` / `isKnownSignatureScheme` / `verifyWithScheme` /
    `defaultSignatureSchemeForCredential`。
- `packages/chain-eth/src/smart-account.js`
  - `registerSession`：未知方案拒绝；显式方案必须与提供的凭据匹配；
  - 双凭据必须显式指定 `signatureScheme`，否则拒绝注册（D3 强制化，消除 EVM
    静默优先）；单凭据仍按凭据推断；
  - `executeFromAgent`：改为按会话记录的 `signatureScheme` 分派，未知方案 fail-closed。
- 导出：`packages/chain-adapters/src/index.js`、`package.json` 的 `exports` 新增
  `./signature-schemes`；`packages/chain-eth/src/index.js` 导出方案常量与默认推断函数。

### Phase 4 — 可插拔验签器

- 新增 `contracts/solidity/src/IIntentVerifier.sol`
  - `verify(bytes32 digest, bytes calldata signature) external view returns (bool)`；
  - 验签器绑定期望签名者，未知/畸形输入必须返回 `false`（不 revert）。
- 新增 `contracts/solidity/src/EcdsaIntentVerifier.sol`
  - 与 `SmartAccount._recover` **逐字节等价**：65 字节 `(r‖s‖v)`、`v ∈ {27,28}`、
    EIP-2 low-S；构造期拒绝零地址。
- 新增 `contracts/solidity/test/IntentVerifier.t.sol`
  - 复用 SmartAccount 的 golden 向量；覆盖错误签名者、篡改摘要、high-S、非法长度、
    非法 `v`、零地址构造。
- `SmartAccount.sol` **未改动**；切换验签器 = 新部署（无代理），本阶段仅提供接口与等价证明。
- `SECURITY_INVARIANTS.md` 新增 §4.3"可插拔验签器升级路径"。

### Phase 5 — 文档纠偏

修正的核心事实：

1. 链上 `registerSession` 对 `agentEvmAddress` **只做非零检查**，不校验其是否由 PQC 根派生；
2. 链上 `executeFromAgent` 只做 secp256k1 `ecrecover`，**当前不做 PQC 验签**；
3. JS 侧会话记录 `signatureScheme`；双凭据未显式指定时仍以 EVM 优先并告警；
4. `Dilithium2` 与 `ml-dsa-44` 是同一 FIPS 204 参数集（pk 1312B / sk 2560B / sig 2420B）。

涉及文件：`README.md`、`SECURITY.md`、`SECURITY_INVARIANTS.md`、
`docs/SPEND-MANDATE-SPEC.md`、`packages/chain-eth/README.md`、
`packages/chain-adapters/README.md`。

### Phase 6 — 版本统一与发布一致性

| 包 | 旧版本 | 新版本 |
|---|---|---|
| `aegis-vault`（`packages/agent-keys`；根聚合包为 private 0.1.0，不发布） | 0.7.0 | 0.8.0 |
| `aegis-agent-sdk` | 0.5.0 | 0.6.0 |
| `aegis-chain-eth` | 0.7.0 | 0.8.0 |
| `aegis-chain-sol` | 0.4.2 | 0.5.2 |
| `aegis-chain-adapters` | 0.4.2 | 0.5.2 |
| `aegis-agent-mcp` | 0.5.0 | 0.6.0 |

- 使用仓库自带的 `scripts/release-bump.mjs --apply` 做 lockstep bump，重指向 15 处内部
  `^` 依赖范围并重新生成 `package-lock.json`。
- 修正 `examples/package.json` 的过期范围（此前未被脚本扫描，导致 `npm install`
  报 `ETARGET aegis-chain-adapters@^0.4.0`）；
- 将 `examples/package.json` 加入 `release-bump.mjs` 的 `SCAN` 列表，防止复发；
- 将 4 个 bin 入口（`mcp-server/src/index.js`、`mcp-server/src/keeper-main.js`、
  `packages/agent-keys-cli/src/cli.js`、`packages/agent-keys-mcp/src/server.js`）在 git
  索引中固定为 `100755`，避免 `npm install` 反复产生 644→755 的 mode 漂移。

说明：脚本按既有规则 bump minor 时保留 patch 位，因此 `chain-sol` / `chain-adapters`
为 `0.5.2`；内部范围统一为 `^0.5.0`，可正常解析。

## 4. 校验结果

| 校验 | 结果 |
|---|---|
| `npm test`（全部 workspace） | exit 0；各 workspace 全通过。mcp-server 共 263 个用例：Node ≥22.5（有 `node:sqlite`）为 263 pass / 0 skip；低版本 Node 跳过 18 个 sqlite 用例，即 245 pass + 18 skip |
| `forge test --use 0.8.24` | 94 passed / 0 failed |
| `node scripts/sync-deny-list.mjs --check` | OK（31 self-escalation + 9 allowance-surface） |
| `node scripts/release-check-deps.mjs --quiet` | PASS（15 个内部引用，0 失败，1 提醒） |

## 5. 兼容性与已知边界

- **v1 地址不变**：golden 快照已固定且测试通过；v2 走独立域分离路径。
- **信封兼容**：v1 与旧 v2 信封仍可解密；新信封才带方案字段。
- **D3 已强制化**：双凭据未显式指定方案时直接拒绝注册；单凭据按凭据推断
  （行为变更，`registerSession` 调用方需补 `signatureScheme`）。
- **链上边界**：`IIntentVerifier` 尚未接入 `SmartAccount`；链上仍只做 secp256k1，
  PQC 验签仅在链下执行。
- **未做**：链上 ML-DSA-44 验签器、代理/原地升级、Phase 6 之外的其他包版本变更。

## 6. 回滚方式

```bash
git revert 08cbda8   # 回滚版本 bump
git revert 402606f   # 回滚功能与文档改动
npm install          # 恢复依赖与 lockfile 状态
```

若要保留功能仅回退版本，可只 revert `08cbda8`，再执行 `npm install` 重建 lockfile。

## 7. 后续建议

1. ✅ 已完成：双凭据场景下显式 `signatureScheme` 已强制必填；
2. ✅ 已完成评估：见 `docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md`；结论为暂不链上部署，等待 precompile 或原型实测达到门槛；
3. 发布前执行 `release-check-deps` 与 `release-preflight`，并按 6 包 lockstep 顺序发布；
4. ✅ 已完成：v1 golden 地址已纳入 `scripts/release-smoke.mjs`，防止派生逻辑回归。
