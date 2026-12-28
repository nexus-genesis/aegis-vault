# 发布 Runbook — npm 13 个包

一页纸：从本地检查到发完验证。所有命令在**仓库根**执行。

> 配套：[NPM-PUBLISH-CHECKLIST.md](./NPM-PUBLISH-CHECKLIST.md) 讲"为什么"，本文件讲"按什么顺序做"。

---

## 0. 一次性配置（不做则发布会 404）

npmjs.com → 每个包的 **Settings → Trusted Publishing → Add**：

| 字段 | 值 |
|---|---|
| Publisher | GitHub Actions |
| Organization | `nexus-genesis` |
| Repository | `aegis-vault` |
| Workflow filename | `npm-publish.yml` |
| Environment | `production` |

**必须逐包添加。** 新包 `aegis-guardrail-mandate` 最容易漏——它没有条目时，publish 会在这一包上失败，而前面的包已经发出去了（重跑可续，但没必要）。

仓库 Settings → Environments 里也要有 `production`（且与上面字段一致）。

---

## 1. 发布前检查（约 5 分钟）

```bash
git pull
npm ci

npm run release:check-deps                        # 内部依赖是否可解析（防 ETARGET）
npm run release:preflight -- --package-versions   # 只跑版本 lockstep，不等 RPC 配置
npm run test:release-packages                     # 全量包测试
```

三条全绿才继续。任何一条红，**不要打 tag**。

> 本地 `test:release-packages` 里涉及链上部署的用例依赖 `contracts/solidity/out`。
> 若该目录是旧产物，会大量报 `InvalidSignature` / digest 不匹配——那是产物过期，
> 不是回归。先 `forge build --use 0.8.24`，或直接以 CI（会先 forge build）为准。

---

## 2. 最近一轮（v0.8.1）的版本与顺序（**已全部发布**）

下表是本轮（v0.8.1，patch）的版本与顺序，用于核对。**下一轮发布前**，把「本轮发布」列替换为各包 `package.json` 的真实版本，并重置状态列。

| # | 包 | 本轮发布 | 状态 | 依赖约束 |
|---|---|---|---|---|
| 1 | `aegis-vault` | 0.8.1 | 已发布 | — |
| 2 | `aegis-chain-eth` | **0.8.1** | 已发布 | → aegis-vault ^0.8.1, aegis-agent-sdk ^0.6.1 |
| 3 | `aegis-agent-sdk` | 0.6.1 | 已发布 | → aegis-vault ^0.8.1, peer chain-eth ^0.8.1 |
| 4 | `aegis-chain-sol` | 0.5.3 | 已发布 | → aegis-vault ^0.8.1 |
| 5 | `aegis-chain-adapters` | 0.5.3 | 已发布 | → aegis-vault ^0.8.1, chain-eth ^0.8.1, chain-sol ^0.5.3 |
| 6 | `aegis-agent-mcp` | 0.6.0 | 未改动（CI 跳过） | → agent-sdk ^0.6.0, chain-adapters ^0.5.0, chain-eth ^0.8.0 |
| 7 | `aegis-guardrail-x402` | 0.2.1 | 已发布 | → aegis-vault ^0.8.1 |
| 8 | `aegis-guardrail-ap2` | 0.2.1 | 已发布 | — |
| 9 | `aegis-guardrail-mandate` | 0.1.0 | 未改动（CI 跳过） | → chain-eth ^0.8.0 |
| 10 | `aegis-erc8004` | 0.2.0 | 未改动（CI 跳过） | — |
| 11 | `aegis-vault-cli` | 0.2.1 | 已发布 | → aegis-vault ^0.8.1 |
| 12 | `aegis-vault-mcp` | 0.2.1 | 已发布 | → aegis-vault ^0.8.1 |
| 13 | `aegis-agent-payment-scan` | 0.1.0 | 已发布（2026-12-28 手工首发） | — |

本轮内容：把 v0.8.0 之后 main 上的安全加固与元数据修正同步到 npm——12-22 Phase 2 加固
（session canonical 签名、custody `jti`、signer 白名单、密钥生命周期）、12-07 五个包补
`exports` 映射（深层导入受限，属破坏性变更，随 patch 一并发布）、12-07 chain-eth `files`
只保留 `test/helpers`。未改动版本的三包由 CI 按「已存在，跳过」处理。

`aegis-agent-payment-scan@0.1.0` 于 2026-12-28 手工首发（npm OIDC 不能创建尚不存在的包）：
发布时 npm 返回 `202` 并先上架 `0.0.0-stage` 占位版本，约 4 分钟后 `0.1.0` 转为 `latest`。
随后用 `npm trust github aegis-agent-payment-scan --repo nexus-genesis/aegis-vault --file npm-publish.yml --env production --allow-publish`
配置了 Trusted Publisher（id `836172e8-1757-4fb5-b882-8c1ec5b5d7c9`），之后的版本由 CI 发布。

`release:check-deps` 会按上表顺序核对：依赖指向未发布版本时直接 FAIL，阻止进入 publish。

---

## 2.1 v2 / v2.1 破坏性变更与迁移（**已部署过上一版的必须读**）

### 为什么不能原地升级

`SmartAccount` **不可升级**：没有代理、没有 `initializer`、没有存储 gap，只有 `constructor`。
因此 v2 不是补丁，而是**新部署 + 客户端换地址**。旧地址上的 session、白名单、余额都不会自动过去。

### 三类破坏性变更

| 变更 | 具体 | 影响 |
|---|---|---|
| **EIP-712 摘要** | domain separator 绑定 `block.chainid` + `address(this)`，摘要结构与上一版不同 | 旧 client 对新合约、新 client 对旧合约都会 `InvalidSignature()` |
| **限额语义** | `maxPerTx` / `maxDaily` 的 `0` 从「无上限」改为「**硬停止**」；`(0,0)` 注册被拒（视为集成 bug） | 沿用旧习惯传 `0` 表示「不限」的调用方，会把额度直接锁死 |
| **白名单与结算** | 白名单按 **address 类型** 存储（不再接受字符串标签）；新增单一资产绑定 `enableSettlement`、结算收据、刹车冷却、两步密钥轮换 | 旧的字符串白名单 / 未绑定结算 token 的配置需要重建 |

补充：`executeFromAgent` 现在显式拒绝 `amount == 0`（`ZeroAmount`）。这与「限额 0 = 停止」是两件事，不要混淆——前者拒绝无效转账，后者关闭某个支出轴。

### 迁移步骤（按序）

1. **重新部署合约**：`constructor(owner, emergencyKey, accountMaxDaily)`，用 v2 字节码。旧部署无法原地升级，也不要用旧字节码配新 client。
2. **先发 `aegis-chain-eth@0.8.0`**，再发依赖它的包（见第 2 节顺序）。`release:check-deps` 会拦住顺序错误。
3. **客户端切地址**：把配置里的 Smart Account 地址指向新部署；升级到对应包版本（`aegis-chain-eth ^0.8.0`）。
4. **重新注册 session**：对新合约逐个 `registerSession`，重建白名单（地址形式）并 `enableSettlement` 绑定结算 token。
5. **处理旧合约余额**：旧地址里若有资产，由 owner 先取出，再废弃旧地址；不要在旧地址上继续注册新 session。
6. **验证**：在测试网跑一笔小额 `executeFromAgent`，确认结算收据生成、拒绝路径返回类型化错误。

### 症状对照（迁移没做全时最先看到的报错）

| 症状 | 含义 | 处置 |
|---|---|---|
| `InvalidSignature()` | 版本不匹配（旧 client ↔ 新合约，或反之） | 对齐 client 版本与合约字节码 |
| `NotRegistered` / `SessionRevokedError` / `SessionExpired` | 新合约上没有该 session，或已撤销/过期 | 重新 `registerSession` |
| `ZeroAmount` | 传了 0 金额 | 这版拒绝零额转账，检查调用参数 |
| `AssetSetNotSingular` / `SettlementAlreadyBound` | 结算绑定不合法 | 每个 session 只绑一个资产，且只绑一次 |
| 下游 `ETARGET` | 包版本顺序错 | 先发 `chain-eth`，见第 2 节 |

---

## 3. 触发

```bash
git tag vX.Y.Z          # 名字只是触发标记，npm 版本以各包 package.json 为准
git push origin vX.Y.Z
```

两种触发方式的区别：

| 方式 | 是否改版本 | 是否发布 |
|---|---|---|
| push tag `v*` | 否，直接用仓库里的版本 | 是 |
| Actions → workflow_dispatch | 是，按 `version` 输入做协调 bump | 仅当 `dry_run=false` |

**不要在打 tag 前手动改版本号**——tag 跑不做 bump，改了就会发出去。

**发布后不要移动已推送的 tag。** 重推指向**同一提交**的 tag 续发是允许的（已存在的版本会跳过）；把 tag 指向新提交再重推则不允许。v0.8.0 曾因 `registry-smoke` 脚本 bug 把 tag 从 `6e1459d` 移到 `8e0abff`，结果 12 个包的 provenance `gitHead` 仍是 `6e1459d`，tag 与发布来源不一致。CI 脚本有问题时，应修脚本后用**新版本号**（patch）发布，而不是移动已发布的 tag。

---

## 4. 运行时看什么

三个 job 串行：`preflight` → `publish` → `registry-smoke`。

- **publish 的 job summary** 每包一行：`✅ 已发布` / `⏭️ 已存在，跳过`
  （跳过是设计行为，允许中途失败后重推同一个 tag——必须仍指向同一提交——续发）
- 失败时 summary 里会带 npm 原始输出 + OIDC 诊断，并自动开 issue（公开可读，不用登录）

---

## 5. 发完验证（3 分钟）

```bash
for n in aegis-vault aegis-agent-sdk aegis-chain-eth aegis-chain-sol aegis-chain-adapters \
         aegis-agent-mcp aegis-guardrail-x402 aegis-guardrail-ap2 \
         aegis-guardrail-mandate aegis-erc8004 aegis-vault-cli aegis-vault-mcp; do
  printf "%-26s " "$n"; npm view "$n" version
done
```

CI 的 `registry-smoke` 只覆盖核心 6 个包（keys/sdk/eth/sol/adapters/mcp）。**其余 6 个要手工验一次安装**：

```bash
d=$(mktemp -d); cd "$d"; npm init -y >/dev/null
npm i aegis-guardrail-mandate aegis-guardrail-ap2 aegis-guardrail-x402 aegis-erc8004 aegis-vault-cli aegis-vault-mcp
node --input-type=module -e "
  for (const p of ['aegis-guardrail-mandate','aegis-guardrail-ap2','aegis-guardrail-x402','aegis-erc8004']) {
    const m = await import(p); console.log(p, 'exports:', Object.keys(m).length);
  }"
```

`aegis-guardrail-mandate` 能 `import` 成功，就说明 `aegis-chain-eth@^0.8.0` 已可解析——这正是最容易被漏掉的那条依赖。

最后跑一次 quickstart 路径 A（见 [QUICKSTART.md](../QUICKSTART.md)），确认陌生人视角可用。

---

## 6. 失败处置

| 症状 | 原因 | 动作 |
|---|---|---|
| `403 ... Two-factor authentication ... required` | 用了 token 而非 OIDC | 不要回退 token；确认 job 有 `id-token: write` 且该包有 Trusted Publisher |
| `404` / `E404` 出现在某个包 | 该包没有 Trusted Publisher 条目 | 补条目后**重推同一个 tag** |
| 下游 `ETARGET: No matching version found` | 依赖范围指向未发布版本 | `release:check-deps` 应已拦截；对照第 2 节确认该包在本轮清单里 |
| 发到一半失败，前面已发出 | fail-fast 设计 | **重推同一个 tag**：已存在的版本会被跳过；不要手动 `npm publish` 补 |
| provenance 缺失 | 缺 `id-token` 权限 | 检查 workflow 的 `permissions` |

原则：**只用重推 tag 恢复，不用手工发布。** 手工发布没有 provenance，也和仓库状态脱钩。

---

## 7. 回滚

- 首选 `npm deprecate <pkg>@<version> "reason"`——保留可安装性，给出警告。
- `npm unpublish` 只有 72 小时窗口，且会让下游 lockfile 解析失败。**默认不用。**
- 真发错了：发一个 patch 版本覆盖 `latest`，不要删历史。

---

## 附：本文件对应的两个守卫

| 守卫 | 命令 | 防的是什么 |
|---|---|---|
| 依赖可解析 | `npm run release:check-deps` | 发得出去、装不上（ETARGET） |
| 版本 lockstep | `npm run release:preflight -- --package-versions` | 交叉引用跨 major.minor 断层 |

两者都已接进 `npm-publish.yml` 的 `preflight` job，任何 FAIL 都会阻止进入 `publish`。
