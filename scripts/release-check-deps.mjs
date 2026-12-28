#!/usr/bin/env node
/**
 * release-check-deps.mjs — 发布前依赖可解析检查（防 ETARGET / 安装 404）
 *
 * 背景（这是已经发生过四次的失败模式）：
 *   guardrail-mandate@0.1.0 依赖 aegis-chain-eth@^0.5.0，而 npm 上只有 0.4.0。
 *   发布本身会成功，但任何人 `npm i aegis-guardrail-mandate` 都会得到
 *   `ETARGET: No matching version found for aegis-chain-eth@^0.5.0`。
 *   发布流水线是「发出去再说」，所以这个错误只能在用户那里暴露。
 *
 * 本脚本在发布前逐包检查每个内部依赖（名字以 aegis- 开头）能否被解析：
 *   (a) 本次发布序列里的某个包，其待发版本满足 range     → 可解析（planned）
 *   (b) npm registry 上已存在满足 range 的版本            → 可解析（published）
 *   (c) 两者都不成立                                       → FAIL
 *
 * 顺序只影响「部分失败时的暴露面」：`npm publish` 不安装依赖，所以 A 先发、
 * 依赖的 B 后发也能在整轮结束后正常安装；但若中途 fail-fast，A 会在 registry
 * 上短暂指向一个不存在的版本。这种情况给 WARN，不阻断发布。
 *
 * 用法：
 *   node scripts/release-check-deps.mjs
 *   node scripts/release-check-deps.mjs --quiet   # 只打印失败项与汇总
 *
 * 退出码 0 = 全部可解析；1 = 存在不可解析依赖。
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const quiet = process.argv.slice(2).includes('--quiet');

// 必须与 .github/workflows/npm-publish.yml 的 publish 循环顺序一致。
const ORDER = [
  'packages/agent-keys',
  'packages/agent-sdk',
  'packages/chain-eth',
  'packages/chain-sol',
  'packages/chain-adapters',
  'mcp-server',
  'packages/guardrail-x402',
  'packages/guardrail-ap2',
  'packages/guardrail-mandate',
  'packages/registry-8004',
  'packages/agent-keys-cli',
  'packages/agent-keys-mcp',
  'packages/agent-payment-scan',
];

// ^A.B.C 的区间判定（0.x 语义：^0.2.2 = >=0.2.2 <0.3.0）。内部依赖只用 caret。
function caretSatisfies(range, version) {
  const rm = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(String(range || '').trim());
  const vm = /^(\d+)\.(\d+)\.(\d+)/.exec(String(version || '').trim());
  if (!rm || !vm) return false;
  const [, lA, lB, lC] = rm.map(Number);
  const [vA, vB, vC] = vm.slice(1).map(Number);
  const gte = vA > lA || (vA === lA && vB > lB) || (vA === lA && vB === lB && vC >= lC);
  if (!gte) return false;
  let uA = lA;
  let uB = lB;
  let uC = lC;
  if (lA > 0) {
    uA = lA + 1;
    uB = 0;
    uC = 0;
  } else if (lB > 0) {
    uB = lB + 1;
    uC = 0;
  } else {
    uC = lC + 1;
  }
  return vA < uA || (vA === uA && vB < uB) || (vA === uA && vB === uB && vC < uC);
}

// registry 解析：让 npm 自己判断 range 是否可达，避免自己实现 semver。
const registryCache = new Map();
function registryResolves(name, range) {
  const key = `${name}@${range}`;
  if (registryCache.has(key)) return registryCache.get(key);
  let ok = false;
  try {
    execFileSync('npm', ['view', key, 'version', '--json'], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 30_000,
    });
    ok = true;
  } catch {
    ok = false;
  }
  registryCache.set(key, ok);
  return ok;
}

const pkgs = [];
for (const dir of ORDER) {
  const file = join(ROOT, dir, 'package.json');
  if (!existsSync(file)) continue;
  const pkg = JSON.parse(readFileSync(file, 'utf8'));
  pkgs.push({
    dir,
    name: pkg.name,
    version: pkg.version,
    private: Boolean(pkg.private),
    deps: { ...(pkg.dependencies || {}), ...(pkg.peerDependencies || {}) },
  });
}

const planned = new Map(pkgs.map((p, i) => [p.name, { version: p.version, index: i }]));

let failures = 0;
let warnings = 0;
let checks = 0;
if (!quiet) console.log('Aegis Vault — 发布前依赖可解析检查\n');

pkgs.forEach((p, i) => {
  const internal = Object.entries(p.deps).filter(([name]) => name.startsWith('aegis-'));
  if (!internal.length) return;
  if (!quiet) console.log(`[${i + 1}/${pkgs.length}] ${p.name}@${p.version}`);
  for (const [name, range] of internal) {
    checks++;
    const target = planned.get(name);
    if (target && caretSatisfies(range, target.version)) {
      if (target.index < i) {
        if (!quiet) console.log(`  ✓ ${name} ${range} → 本次更早发布 ${target.version}`);
      } else {
        warnings++;
        if (!quiet) {
          console.log(
            `  ⚠ ${name} ${range} → 本轮稍后发布 ${target.version}（中途失败会短暂断层，重跑可修复）`,
          );
        }
      }
      continue;
    }
    if (registryResolves(name, range)) {
      if (!quiet) console.log(`  ✓ ${name} ${range} → registry 已可解析`);
      continue;
    }
    console.log(
      `  ✗ ${name} ${range} → 不可解析：registry 无匹配版本，且本轮发布序列里也没有满足该范围的版本`,
    );
    failures++;
  }
});

console.log('\n──── 汇总 ────');
console.log(`  检查 ${checks} 个内部依赖引用，失败 ${failures} 个，提醒 ${warnings} 个`);
if (failures > 0) {
  console.log('\nDEPS FAIL — 直接发布会让下游 npm i 报 ETARGET。先修版本范围，或把缺失的包纳入本轮发布。');
  process.exit(1);
}
console.log('\nDEPS PASS — 所有内部依赖在发布时均可解析。');
