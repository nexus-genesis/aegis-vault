# Quickstart

两条路，按你手上有什么选：

| | 路径 A：离线验证 | 路径 B：链上拦截 |
|---|---|---|
| 需要 | Node 18+ | Node 18+ 和 Foundry |
| 看到什么 | 篡改授权 → 验签失败 | 5 笔支付在链上被拒绝 |
| 时间 | 2 分钟 | 5 分钟 |
| 依赖链 | 无 | 本地 anvil |

---

## 路径 A：验证一份被篡改的授权（无链）

```bash
mkdir aegis-try && cd aegis-try && npm init -y
npm i aegis-guardrail-mandate aegis-chain-eth ethers
```

新建 `try.mjs`：

```js
import { Wallet } from 'ethers';
import { signIntentDigest } from 'aegis-chain-eth';
import { canonicalizeMandate, mandateDigest, verifyMandate } from 'aegis-guardrail-mandate';

const owner = Wallet.createRandom();   // 生产环境：读 SmartAccount.owner()
const agent = Wallet.createRandom();

const mandate = {
  v: 1,
  account: '0x6e68f8caa6829cd08aa1b0746a7d0e5cf029a116',
  sessionId: '0x' + '11'.repeat(32),
  agentId: 'demo-agent',
  agentKey: agent.address.toLowerCase(),   // 必须小写，校验和大小写会被拒
  chainId: 84532,
  asset: '0x036cbd53842c5426634e7929541ec2318f3dcf7e',
  maxPerTx: '50000',                        // 0.05 USDC（6 位小数）
  maxDaily: '100000',                       // 0.10 USDC
  issuedAt: Date.now(),
  expiresAt: Date.now() + 3600_000,
};

const canonical = canonicalizeMandate(mandate);
const signature = signIntentDigest(mandateDigest(canonical), owner.privateKey);
const opts = { signature, owner: owner.address, chainId: 84532, acceptedAssets: [mandate.asset] };

console.log('原始  ', verifyMandate(canonical, opts));

const raised = canonical.replace('"maxPerTx":"50000"', '"maxPerTx":"60000"');
console.log('改额度', verifyMandate(raised, opts));

const overDaily = canonical.replace('"maxPerTx":"50000"', '"maxPerTx":"500000"');
console.log('超日限', verifyMandate(overDaily, opts));

console.log('美化  ', verifyMandate(JSON.stringify(JSON.parse(canonical), null, 2), opts));
```

```bash
node try.mjs
```

期望输出（只看 `ok` 和 `code`）：

```
原始   { ok: true,  code: null, ... }
改额度 { ok: false, code: 'MANDATE_BAD_SIGNATURE', ... }
超日限 { ok: false, code: 'MANDATE_MALFORMED', ... }
美化   { ok: false, code: 'MANDATE_MALFORMED', ... }
```

四行就是全部卖点：

1. **合法的能过**
2. **签名后改一个数字，恢复出别的地址**
3. **单笔改成超过日累计，连签名都不用验就被结构检查拦下**（`maxPerTx must not exceed maxDaily`）
4. **多一个空格，不算"同一个东西"**

第 4 条是很多人第一次会踩的：规范要求字节级唯一，不是"语义相同"。

---

## 路径 B：看一笔支付在链上被拒绝

前置：`node -v` ≥ 18；Foundry

```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
```

```bash
git clone https://github.com/nexus-genesis/aegis-vault
cd aegis-vault
npm install
cd contracts/solidity && forge build --use 0.8.24 && cd ../..
node examples/demo-onchain-guard.mjs
```

> 若 `forge build` 报 `bin/solc-0.8.24.exe does not exist`，说明 `foundry.toml` 里是 Windows 路径，
> 用上面的 `--use 0.8.24` 覆盖即可，不必改配置。

脚本会自动起 anvil、部署合约、注资、跑 7 个场景。结尾应该是：

```
结果: 5 笔在链上被拒绝，2 笔通过
```

中间那 5 条每一行都带 `status 0` 和 revert 原因：

| 场景 | reason |
|---|---|
| 超单笔 | `AmountExceedsPerTx(50000)` |
| 超日累计 | `AmountExceedsDaily(80000)` |
| 篡改金额 | `InvalidSignature()` |
| 重放 nonce | `BadNonce(3, 1)` |
| 暂停后支付 | `AccountPaused()` |

**关键点**：这 5 次拒绝发生在合约里，Agent 手里有合法私钥也没用。不是 SDK 层的"检查"，是链上回滚。

---

## 常见问题

**`ERR_MODULE_NOT_FOUND: ethers`**
在 `aegis-try` 目录里没执行 `npm i`，或 `node` 版本 < 18。

**`Cannot find package 'aegis-guardrail-mandate'`**
该包尚未发布到 npm（见 `docs/publish/NPM-PUBLISH-CHECKLIST.md`）；在此之前用仓库内路径：
`npm i` 后直接 `import … from './packages/guardrail-mandate/src/index.js'`。

**想用真 USDC 而不是本地 mock**
把 `ASSET_TOKEN` 设成 Base Sepolia 的 USDC 地址，并让 owner 账户持有至少 1 USDC：
`RPC_URL=https://sepolia.base.org ASSET_TOKEN=0x036CbD53842c5426634e7929541eC2318f3dCF7e node examples/demo-onchain-guard.mjs`

---

## 接下来读什么

- 授权格式：[`docs/SPEND-MANDATE-SPEC.md`](./SPEND-MANDATE-SPEC.md)
- 与 AP2 怎么组合：[`docs/AP2-INTEROP.md`](./AP2-INTEROP.md)
- 安全边界：[`SECURITY_INVARIANTS.md`](../SECURITY_INVARIANTS.md)
