# npm 发布清单

目标：让陌生人在 `npm i` 之后 5 分钟内跑通，而不是读源码。

现状（2026-12 实测，勿凭印象）：

- **发布已完成（v0.8.1 轮次）**：9 个有改动的包已发 patch，`latest` 与仓库一致：
  `aegis-vault@0.8.1`、`aegis-chain-eth@0.8.1`、`aegis-agent-sdk@0.6.1`、
  `aegis-chain-sol@0.5.3`、`aegis-chain-adapters@0.5.3`、`guardrail-x402/ap2@0.2.1`、
  `vault-cli@0.2.1`、`vault-mcp@0.2.1`；未改动的 `aegis-agent-mcp@0.6.0`、
  `guardrail-mandate@0.1.0`、`erc8004@0.2.0` 保持原版本（CI 跳过）。
- **未发布**：`aegis-agent-payment-scan@0.1.0` —— `npm-publish.yml` 的 publish 循环尚未包含
  `packages/agent-payment-scan`，且新包需要先在 npmjs.com 配置 Trusted Publisher。
- **元数据**：`description` 全包已有；`repository` 已补齐；各包 `LICENSE` 已补齐。
- **`exports`**：`guardrail-x402/ap2`、`vault-cli`、`vault-mcp` 在 v0.8.1 补上（深层导入受限，
  属破坏性变更）；`aegis-agent-mcp` 的 `exports` 已在仓库、待下次发布带上；其余包已有。

## 0. 前置检查

```bash
npm view aegis-guardrail-mandate version    # 404 = 名字可用；有版本 = 已被占用
```

- [ ] 目标包已在 npmjs 配置 **Trusted Publisher**（GitHub Actions / `nexus-genesis` / `aegis-vault` / `npm-publish.yml` / `production`，并勾选允许直接发布）
- [ ] 根 `LICENSE`（MIT）已存在，且已复制进各包目录

> 发布走 CI（tag 触发 `npm-publish.yml`，OIDC + provenance）。**不要手动 `npm publish`**：本账号的 2FA 策略会拒绝带 token 的发布（403 `Two-factor authentication ... required`），这也是早期四次发布失败的根因。

## 1. 元数据核对（逐项，已大部分就绪）

| 字段 | 要求 | 原因 |
|---|---|---|
| `description` | 一句话，含 agent / spend limit 关键词 | npm 搜索与卡片 |
| `repository` | `{"type":"git","url":"git+https://github.com/nexus-genesis/aegis-vault.git","directory":"packages/xxx"}` | 源码链接 |
| `keywords` | `["ai-agents","payments","x402","ap2","erc-4337"]` | 可发现性 |
| `engines` | `{"node":">=18"}` | CI 已覆盖 18/20/22 |
| `exports` | `{".":"./src/index.js"}` | 仅对新包；已发布包见上文警告 |
| `LICENSE` 文件 | 包目录内一份 | npm 只打包包内文件，根目录的不会跟着走 |

## 2. 依赖顺序（不能乱）

```
aegis-chain-eth  →  aegis-guardrail-ap2  →  aegis-guardrail-mandate
```

- `aegis-chain-eth` 依赖已发布的 `aegis-vault@^0.8.0`、`aegis-agent-sdk@^0.6.0` —— 发布前先 `npm view` 确认这两个版本真的在。
- `aegis-guardrail-mandate` 依赖 `aegis-chain-eth@^0.8.0`：先发 chain-eth，再发 mandate。
- `aegis-guardrail-ap2` 只依赖 `ethers`，可与 chain-eth 并行，但放在中间发最省心。

## 3. 版本策略

- 保持 `0.x`，**各包独立版本**，不追求对齐。
- 依赖用 `^`，但发布时确认范围能解析到刚发的版本。
- 预发用 `--tag next`，验证通过再 `npm dist-tag add <pkg>@<ver> latest`。
- **不要**为了"占名字"发 `0.0.1` 空包——后续所有下载量都会被这个包吃掉。

## 4. 发布前本地检查

```bash
# 每个包看内容清单，确认没有多余文件、没有漏文件
npm pack --dry-run --workspace packages/chain-eth
npm pack --dry-run --workspace packages/guardrail-ap2
npm pack --dry-run --workspace packages/guardrail-mandate

# 检查依赖树能否解析（会暴露 version range 写错）
npm ls --workspaces --depth=0
```

- [ ] tarball 里有 `src/`、`README.md`、`LICENSE`，没有 `test/`（chain-eth 的 `files` 含 `test`，确认是有意的 test-helpers）
- [ ] `main` / `exports` 指向的文件真实存在

## 5. 发布

**推荐：CI + provenance**（可验证"这个包确实由这个仓库的这次提交构建"）。

```yaml
# .github/workflows/npm-publish.yml 关键片段（实际按依赖顺序发布 12 个包）
permissions:
  contents: read
  id-token: write
steps:
  - run: npm ci
  - run: npm publish --workspace packages/chain-eth --access public --provenance
```

**不要手动 `npm publish`。** 本账号 2FA 策略会拒绝带 token 的发布（403），且手动发布没有 provenance。失败续发一律重推**指向同一提交**的 tag（见 [RELEASE-RUNBOOK.md](./RELEASE-RUNBOOK.md) §3/§6）。

## 6. 发布后验证（必做，别跳）

```bash
TMP=$(mktemp -d) && cd $TMP && npm init -y
npm i aegis-guardrail-mandate aegis-chain-eth ethers
node --input-type=module -e "import('aegis-guardrail-mandate').then(m=>console.log(Object.keys(m)))"
```

- [ ] 干净目录能装（没有 workspace 泄漏）
- [ ] `node -e` 能 import
- [ ] 按 `docs/QUICKSTART.md` 的路径 A 跑一遍，输出与文档一致

**这一步是整个清单里唯一能证明"陌生人能用"的环节。** 跳过它，等于没发布。

## 7. 出问题怎么办

| 情况 | 处理 |
|---|---|
| 发错版本 | 72h 内可 `npm unpublish <pkg>@<ver>`；超过 72h 只能 `npm deprecate` |
| 依赖范围写错 | 立即发补丁版，同时 `deprecate` 坏版本 |
| 包名被占 | 改用 scope，**不要**改包名后不发（会让你在两个名字间摇摆） |

## 8. 发布后的三件事

1. 根 `README.md` 与 `llms.txt` 加上 `npm i` 一行
2. 每个包 README 顶部加安装命令和 quickstart 链接
3. 打 git tag：`git tag vX.Y.Z && git push origin vX.Y.Z`（发布后**不要移动**已推送的 tag）

---

## 已完成（2026-12，v0.8.1 轮次）

1. **代码与 npm 对齐** —— 9 个在 v0.8.0 之后有改动的包已发 patch：`aegis-vault@0.8.1`
   包含 12-22 Phase 2 加固（custody `jti`、session canonical 等），`guardrail-x402/ap2`、
   `vault-cli`、`vault-mcp` 补上 `exports` 映射，`chain-eth` 的 `files` 只保留 `test/helpers`。
2. **tag 与发布来源一致** —— `v0.8.1` 指向 `02a58c6`；preflight、publish、registry-smoke 均通过。
3. **`exports` 4 包补齐** —— `guardrail-x402/ap2`、`vault-cli`、`vault-mcp` 已随 patch 发布。

## 仍待处理

1. **`aegis-agent-payment-scan@0.1.0` 未发布** —— 需要（a）把 `packages/agent-payment-scan`
   加入 `npm-publish.yml` publish 循环（需 `workflow` scope），（b）在 npmjs.com 为该包配置
   Trusted Publisher。
2. **`exports` 属破坏性变更** —— 4 个包在 patch 版本（0.2.1）中新增 `exports`，旧版本无此限制；
   使用未公开深层导入的消费者需改用导出入口（或固定旧版本）。`aegis-agent-mcp` 的 `exports`
   已在仓库，待下次发布带上。
3. **审计** —— 外部审计未开始，不阻塞发布。
4. **tag 不可移动** —— 发布后的 tag 不得指向新提交；修 CI 用新 patch 版本（见 [RELEASE-RUNBOOK.md](./RELEASE-RUNBOOK.md) §3）。
