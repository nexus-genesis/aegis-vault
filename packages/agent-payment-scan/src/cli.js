#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { scan, VERSION } from './scanner.js';
import { toSarif } from './sarif.js';

const SEVERITY_RANK = { low: 1, medium: 2, high: 3 };
const FAIL_ON_VALUES = new Set(['none', 'low', 'medium', 'high']);
const FORMAT_VALUES = new Set(['text', 'json', 'sarif']);

function printHelp() {
  console.log(`aegis-agent-payment-scan ${VERSION}

Heuristic security scan for agent payment code (x402, AP2, ERC-8004, EVM/Solana).

Usage:
  aegis-agent-payment-scan [paths...] [options]

Options:
  --format <text|json|sarif>   Output format (default: text)
  --output, -o <file>          Write output to a file instead of stdout
  --fail-on <none|low|medium|high>
                               Exit 1 when a finding at or above this severity
                               is present (default: none)
  --exclude <names>            Comma-separated directory/file names to skip
  --quiet                      Suppress the summary line
  --version, -v                Print version
  --help, -h                   Print this help

Examples:
  aegis-agent-payment-scan .
  aegis-agent-payment-scan src contracts --format sarif -o results.sarif
  aegis-agent-payment-scan . --fail-on high --exclude test,fixtures

Exit codes:
  0  no findings at/above --fail-on
  1  findings at/above --fail-on
  2  usage error
`);
}

function parseArgs(argv) {
  const options = {
    format: 'text',
    output: null,
    failOn: 'none',
    exclude: [],
    paths: [],
    quiet: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      printHelp();
      process.exit(0);
    }
    if (arg === '--version' || arg === '-v') {
      console.log(VERSION);
      process.exit(0);
    }
    if (arg === '--format') {
      options.format = argv[++i];
      continue;
    }
    if (arg === '--output' || arg === '-o') {
      options.output = argv[++i];
      continue;
    }
    if (arg === '--fail-on') {
      options.failOn = argv[++i];
      continue;
    }
    if (arg === '--exclude') {
      options.exclude.push(...String(argv[++i] || '').split(',').map((item) => item.trim()).filter(Boolean));
      continue;
    }
    if (arg === '--quiet') {
      options.quiet = true;
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    }
    options.paths.push(arg);
  }

  if (!FORMAT_VALUES.has(options.format)) {
    throw new Error(`Invalid --format: ${options.format}`);
  }
  if (!FAIL_ON_VALUES.has(options.failOn)) {
    throw new Error(`Invalid --fail-on: ${options.failOn}`);
  }
  if (options.paths.length === 0) options.paths.push('.');
  return options;
}

function formatText(result) {
  const lines = [];
  for (const finding of result.findings) {
    lines.push(`${finding.file}:${finding.line}:${finding.column}  ${finding.severity.toUpperCase().padEnd(6)}  ${finding.ruleId}  ${finding.message}`);
    if (finding.snippet) lines.push(`    ${finding.snippet}`);
    lines.push(`    fix: ${finding.help}`);
  }
  if (!result.summary.total) {
    lines.push(`No findings in ${result.filesScanned} file(s).`);
  } else {
    lines.push('');
    lines.push(`${result.summary.total} finding(s) in ${result.filesScanned} file(s) (${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.low} low)`);
  }
  return lines.join('\n');
}

function render(result, format) {
  if (format === 'json') {
    return JSON.stringify({
      tool: 'aegis-agent-payment-scan',
      version: VERSION,
      ...result
    }, null, 2);
  }
  if (format === 'sarif') {
    return JSON.stringify(toSarif(result), null, 2);
  }
  return formatText(result);
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`error: ${error.message}`);
    console.error('Run with --help for usage.');
    process.exit(2);
  }

  let result;
  try {
    result = scan({ paths: options.paths, exclude: options.exclude });
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exit(1);
  }

  const output = render(result, options.format);
  if (options.output) {
    const directory = path.dirname(options.output);
    if (directory && directory !== '.') fs.mkdirSync(directory, { recursive: true });
    fs.writeFileSync(options.output, `${output}\n`);
    if (!options.quiet) {
      console.error(`Wrote ${result.summary.total} finding(s) to ${options.output}`);
    }
  } else {
    console.log(output);
  }

  if (options.failOn === 'none') process.exit(0);
  const threshold = SEVERITY_RANK[options.failOn];
  const failed = result.findings.some((finding) => SEVERITY_RANK[finding.severity] >= threshold);
  process.exit(failed ? 1 : 0);
}

main();
