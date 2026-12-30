/**
 * 任务 11：CI 工具链固定与全量回归防回退测试。
 *
 * 防止后续改动把 CI 重新切回浮动的 Foundry stable / 旧 Node / 浮动 Rust
 * toolchain，或漏掉 security/** 分支触发 / 全量 npm test / Solana Rust 测试。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');

test('[任务11] CI 固定所有工具链版本且覆盖安全分支与全量回归', () => {
  const ci = read('../.github/workflows/ci.yml');
  const foundryToml = read('../contracts/solidity/foundry.toml');
  const pkg = JSON.parse(read('../package.json'));

  // 安全分支必须触发 CI
  assert.match(ci, /branches:\s*\[[^\]]*'security\/\*\*'[^\]]*\]/, 'push trigger must include security/**');

  // 禁止浮动版本
  assert.doesNotMatch(ci, /version:\s*stable\b/, 'Foundry version must be pinned, not stable');
  assert.doesNotMatch(ci, /toolchain:\s*['"]?stable['"]?\s*$/m, 'Rust toolchain must be pinned');
  assert.doesNotMatch(ci, /node-version:\s*\[[^\]]*\b(?:16|18|20)\.x\b/, 'Node <22.5 is unsupported for node:sqlite');

  // Foundry + solc 固定
  const foundryPins = ci.match(/version:\s*v1\.11\.0/g) || [];
  assert.ok(foundryPins.length >= 2, `Foundry must be pinned in both jobs (found ${foundryPins.length})`);
  const forgeBuildLines = ci.split(/\r?\n/).filter((l) => /run:\s*forge (build|test)/.test(l));
  assert.ok(forgeBuildLines.length >= 2, 'expected forge build + forge test commands');
  for (const line of forgeBuildLines) {
    assert.match(line, /--use 0\.8\.24\b/, `forge command must pin solc 0.8.24: ${line}`);
  }
  assert.match(ci, /forge build --use 0\.8\.24 --force/, 'CI build must force rebuild from pinned solc');
  assert.match(foundryToml, /solc\s*=\s*"bin\/solc-0\.8\.24\.exe"/, 'local foundry.toml pins solc 0.8.24 binary');

  // Node 矩阵只含受支持版本
  assert.match(ci, /node-version:\s*\[22\.x,\s*24\.x\]/, 'Node matrix must pin supported 22.x/24.x');

  // 全量回归（不只是 release 子集）
  assert.match(ci, /run:\s*npm test\s*$/m, 'CI must run full npm test');
  assert.doesNotMatch(ci, /run:\s*npm run test:release-packages\s*$/m, 'do not substitute partial release test for full regression');
  assert.match(pkg.scripts.test, /node --test test\/\*\.test\.js/, 'root npm test must include root pin tests');

  // Solana guard 固定 Rust toolchain + locked Cargo test
  assert.match(ci, /solana-guard:/, 'CI must include solana-guard job');
  assert.match(ci, /toolchain:\s*['"]1\.101\.0['"]/, 'Rust toolchain must be pinned to 1.101.0');
  assert.match(ci, /cargo test --locked --manifest-path contracts\/solana\/aegis-guard\/Cargo\.toml/, 'CI must run cargo test --locked');
  assert.ok(existsSync(`${ROOT}contracts/solana/aegis-guard/Cargo.lock`), 'Cargo.lock must be checked in');

  // 锁文件存在（npm ci 依赖）
  assert.ok(existsSync(`${ROOT}package-lock.json`), 'package-lock.json must exist for npm ci');
});
