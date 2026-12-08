import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './rules.js';

export const VERSION = '0.1.0';

const SUPPORTED_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.sol']);
const DEFAULT_EXCLUDES = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.turbo'
]);
const MAX_FILE_BYTES = 1_000_000;

function shouldExclude(name, userExcludes) {
  if (DEFAULT_EXCLUDES.has(name)) return true;
  return userExcludes.some((pattern) => {
    if (pattern.includes('*')) {
      const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      return new RegExp(`^${escaped}$`).test(name);
    }
    return name === pattern;
  });
}

function collectFiles(target, files, userExcludes) {
  let stat;
  try {
    stat = fs.statSync(target);
  } catch {
    return;
  }
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    if (shouldExclude(path.basename(target), userExcludes)) return;
    for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory() && shouldExclude(entry.name, userExcludes)) continue;
      collectFiles(path.join(target, entry.name), files, userExcludes);
    }
    return;
  }
  if (stat.isFile() && SUPPORTED_EXTENSIONS.has(path.extname(target))) {
    if (stat.size > MAX_FILE_BYTES) return;
    files.push(target);
  }
}

export function summarize(findings) {
  const bySeverity = { high: 0, medium: 0, low: 0 };
  const byRule = {};
  for (const finding of findings) {
    if (bySeverity[finding.severity] !== undefined) bySeverity[finding.severity] += 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] || 0) + 1;
  }
  return {
    total: findings.length,
    high: bySeverity.high,
    medium: bySeverity.medium,
    low: bySeverity.low,
    byRule
  };
}

/**
 * Scan one or more paths for agent-payment risk patterns.
 * @param {{cwd?: string, paths?: string[], exclude?: string[]}} [options]
 * @returns {{findings: object[], filesScanned: number, summary: object}}
 */
export function scan(options = {}) {
  const cwd = options.cwd || process.cwd();
  const paths = options.paths && options.paths.length > 0 ? options.paths : ['.'];
  const userExcludes = options.exclude || [];
  const files = [];

  for (const target of paths) {
    collectFiles(path.resolve(cwd, target), files, userExcludes);
  }

  const uniqueFiles = [...new Set(files)];
  const findings = [];

  for (const file of uniqueFiles) {
    let content;
    try {
      content = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    const extension = path.extname(file);
    const relative = path.relative(cwd, file) || path.basename(file);
    for (const rule of RULES) {
      if (!rule.extensions.includes(extension)) continue;
      let ruleFindings;
      try {
        ruleFindings = rule.detect(file, content, extension);
      } catch {
        continue;
      }
      for (const finding of ruleFindings) {
        findings.push({ ...finding, file: relative });
      }
    }
  }

  findings.sort((a, b) => (
    a.file.localeCompare(b.file)
    || a.line - b.line
    || a.column - b.column
    || a.ruleId.localeCompare(b.ruleId)
  ));

  return {
    findings,
    filesScanned: uniqueFiles.length,
    summary: summarize(findings)
  };
}

export default { scan, summarize, VERSION };
