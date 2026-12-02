# npm 发布清单

目标：让陌生人在 `npm i` 之后 5 分钟内跑通，而不是读源码。

现状：所有包都是 `private` 之外的可发布状态，但**元数据不完整**，且从未发布过。按下面顺序做，一次过。

---

## 0. 前置检查

```bash
npm whoami                                  # 必须已登录
npm view aegis-guardrail-mandate version    # 404 = 名字可用；有版本 = 已被占用
```

- [ ] npm 账号已开 **2FA**（发布必需，`--otp` 或浏览器确认）
- [ ] 确认 scope：无 scope 的 `aegis-*` 若被占，改用 `@aegis-vault/guardrail-mandate`
- [ ] 根 `LICENSE`（MIT）已存在

## 1. 补齐元数据（三个包都缺）

逐个包改 `package.json`，缺一项就别发：

| 字段 | 值 | 原因 |
|---|---|---|
| `description` | 一句话，含关键词 agent / spend limit | npm 搜索与卡片 |
| `repository` | `{"type":"git","url":"git+https://github.com/nexus-genesis/aegis-vault.git","directory":"packages/xxx"}` | 源码链接 |
| `homepage` | `https://github.com/nexus-genesis/aegis-vault#readme` | 卡片 |
| `bugs` | `{"url":"…/issues"}` | 反馈入口 |
| `keywords` | `["ai-agents","payments","x402","ap2","erc-4337"]` | 可发现性 |
| `engines` | `{"node":">=18"}` | CI 已覆盖 18/20/22 |
| `publishConfig` | `{"access":"public"}` | 防误发私有 |
| `exports` | `{".":"./src/index.js"}` | 禁止深层导入，留升级余地 |

**另需**：把根 `LICENSE` 复制进每个包目录。npm 只打包包内文件，根目录的 LICENSE 不会跟着走。

## 2. 依赖顺序（不能乱）

```
aegis-chain-eth  →  aegis-guardrail-ap2  →  aegis-guardrail-mandate
```

- `aegis-chain-eth` 依赖已发布的 `aegis-vault@^0.7.0`、`aegis-agent-sdk@^0.5.0` —— 发布前先 `npm view` 确认这两个版本真的在。
- `aegis-guardrail-mandate` 依赖 `aegis-chain-eth@^0.5.0`：先发 chain-eth，再发 mandate。
- `aegis-guardrail-ap2` 只依赖 `ethers`，可与 chain-eth 并行，但放在中间发最省心。

## 3. 版本策略

- 保持 `0.x`，**三个包独立版本**，不追求对齐。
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
# .github/workflows/publish.yml 关键片段
permissions:
  contents: read
  id-token: write
steps:
  - run: npm ci
  - run: npm publish --workspace packages/chain-eth --access public --provenance
```

**手动发布**（先做一次，确认可行）：

```bash
npm publish --workspace packages/chain-eth --access public --otp=<6位>
npm publish --workspace packages/guardrail-ap2 --access public --otp=<6位>
npm publish --workspace packages/guardrail-mandate --access public --otp=<6位>
```

注意：`--workspace` 发布时 npm 会读取该包的 `package.json`；若报 `private`，检查是否漏删或 `publishConfig` 写错。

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
| 发错版本 | 24h 内可 `npm unpublish <pkg>@<ver>`；超过 72h 只能 `npm deprecate` |
| 依赖范围写错 | 立即发补丁版，同时 `deprecate` 坏版本 |
| 包名被占 | 改用 scope，**不要**改包名后不发（会让你在两个名字间摇摆） |

## 8. 发布后的三件事

1. 根 `README.md` 与 `llms.txt` 加上 `npm i` 一行
2. 每个包 README 顶部加安装命令和 quickstart 链接
3. 打 git tag：`git tag chain-eth-v0.5.1 && git push --tags`

---

## 阻塞项（现在就能看到）

1. 三个包的 `description` / `repository` / `exports` 全缺 —— 半小时能补齐。
2. 各包目录没有 `LICENSE` —— 复制即可。
3. `aegis-chain-eth` 的 `files` 包含 `test`，需确认是否只想要 `test/helpers`。
4. 没有发布工作流 —— 建议先手动发一次，再加 CI provenance。
