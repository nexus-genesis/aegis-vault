# 发布 Runbook — npm 11 个包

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
npm run test:release-packages                     # 697 个测试
```

三条全绿才继续。任何一条红，**不要打 tag**。

---

## 2. 本轮要发的 11 个包

| # | 包 | npm 现值 | 将发 |
|---|---|---|---|
| 1 | `aegis-agent-sdk` | 0.4.0 | 0.5.0 |
| 2 | `aegis-chain-eth` | 0.4.0 | 0.5.0 |
| 3 | `aegis-chain-sol` | 0.3.2 | 0.4.2 |
| 4 | `aegis-chain-adapters` | 0.3.2 | 0.4.2 |
| 5 | `aegis-agent-mcp` | 0.4.0 | 0.5.0 |
| 6 | `aegis-guardrail-x402` | 0.1.0 | 0.2.0 |
| 7 | `aegis-guardrail-ap2` | 0.1.0 | 0.2.0 |
| 8 | `aegis-guardrail-mandate` | 未发布 | 0.1.0 |
| 9 | `aegis-erc8004` | 0.1.0 | 0.2.0 |
| 10 | `aegis-vault-cli` | 0.1.0 | 0.2.0 |
| 11 | `aegis-vault-mcp` | 0.1.0 | 0.2.0 |

`aegis-vault@0.7.0` 已是当前版本，本轮不发。

---

## 3. 触发

```bash
git tag v0.7.1          # 名字只是触发标记，npm 版本以各包 package.json 为准
git push origin v0.7.1
```

两种触发方式的区别：

| 方式 | 是否改版本 | 是否发布 |
|---|---|---|
| push tag `v*` | 否，直接用仓库里的版本 | 是 |
| Actions → workflow_dispatch | 是，按 `version` 输入做协调 bump | 仅当 `dry_run=false` |

**不要在打 tag 前手动改版本号**——tag 跑不做 bump，改了就会发出去。

---

## 4. 运行时看什么

三个 job 串行：`preflight` → `publish` → `registry-smoke`。

- **publish 的 job summary** 每包一行：`✅ 已发布` / `⏭️ 已存在，跳过`
  （跳过是设计行为，允许中途失败后重推同一个 tag 续发）
- 失败时 summary 里会带 npm 原始输出 + OIDC 诊断，并自动开 issue（公开可读，不用登录）

---

## 5. 发完验证（3 分钟）

```bash
for n in aegis-agent-sdk aegis-chain-eth aegis-chain-sol aegis-chain-adapters \
         aegis-agent-mcp aegis-guardrail-x402 aegis-guardrail-ap2 \
         aegis-guardrail-mandate aegis-erc8004 aegis-vault-cli aegis-vault-mcp; do
  printf "%-26s " "$n"; npm view "$n" version
done
```

CI 的 `registry-smoke` 只覆盖核心 6 个包（keys/sdk/eth/sol/adapters/mcp）。**其余 5 个要手工验一次安装**：

```bash
d=$(mktemp -d); cd "$d"; npm init -y >/dev/null
npm i aegis-guardrail-mandate aegis-guardrail-ap2 aegis-guardrail-x402 aegis-erc8004 aegis-vault-cli
node --input-type=module -e "
  for (const p of ['aegis-guardrail-mandate','aegis-guardrail-ap2','aegis-guardrail-x402','aegis-erc8004']) {
    const m = await import(p); console.log(p, 'exports:', Object.keys(m).length);
  }"
```

`aegis-guardrail-mandate` 能 `import` 成功，就说明 `aegis-chain-eth@^0.5.0` 已可解析——这正是最容易被漏掉的那条依赖。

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
