# aegis-agent-payment-scan

Heuristic security scanner for **agent payment code** — x402, AP2, ERC-8004, and any EVM or Solana agent stack.

Zero dependencies. No telemetry. Runs offline in your CI. Outputs text, JSON, or SARIF for GitHub code scanning.

> This is a first-pass review tool, not an audit. It catches common, expensive mistakes before a human review.

## Why

Agents now move real money. Most integrations get the happy path right and miss one of six things:

| Rule | What it catches | Severity |
|---|---|---|
| `APG001` | Hardcoded key material, or secrets written to logs | high |
| `APG002` | Payment amount comes from the request without a visible spend limit | medium |
| `APG003` | Replay protection uses an in-memory `Set`/`Map` that resets on restart | medium |
| `APG004` | ERC-20 `transfer` / `transferFrom` return value is not checked | medium |
| `APG005` | Signing/verification has no domain separation (chainId, verifying contract, purpose) | medium |
| `APG006` | Payment/authorization hash does not bind amount, recipient, chain, and nonce | high |

## Quick start

From this repository:

```bash
node packages/agent-payment-scan/src/cli.js .
```

Once published:

```bash
npx aegis-agent-payment-scan .
```

SARIF for GitHub code scanning:

```bash
npx aegis-agent-payment-scan . --format sarif -o agent-payment-scan.sarif
```

Fail CI on high-severity findings:

```bash
npx aegis-agent-payment-scan . --fail-on high
```

## GitHub Action

```yaml
name: agent-payment-scan
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: nexus-genesis/aegis-vault/packages/agent-payment-scan@main
        with:
          path: .
          fail-on: high
          format: sarif
          output: agent-payment-scan.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-payment-scan.sarif
```

The action does not upload for you — add the `upload-sarif` step so findings appear in the Security tab.

## CLI

```
aegis-agent-payment-scan [paths...] [options]

  --format <text|json|sarif>     Output format (default: text)
  --output, -o <file>            Write to a file instead of stdout
  --fail-on <none|low|medium|high>
                                 Exit 1 at or above this severity (default: none)
  --exclude <names>              Comma-separated directory/file names to skip
  --quiet                        Suppress the summary line
  --version, -v                  Print version
  --help, -h                     Print help
```

Supported files: `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.sol`.

## Design choices

- **Zero dependencies.** The scanner uses only Node built-ins, so the GitHub Action works without `npm install`.
- **Fail closed on parse errors.** A rule that cannot analyze a file is skipped; the file is still reported as scanned.
- **No telemetry.** Nothing leaves the runner. There is no account, token, or network call.
- **Heuristic by design.** Findings are prompts for a human review, not verdicts. False positives are expected; tune `--fail-on` and `--exclude`.
- **Global by default.** English-first docs, no chain-specific assumptions, works with x402 on any EVM chain and with AP2/ERC-8004 payloads.

## Roadmap

- Python and Go rules (the same six risk classes)
- x402 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` header-flow checks
- AP2 mandate canonicalization checks
- Solidity AST-based checks to replace regex heuristics

## License

MIT. Contributions welcome — open an issue with a minimal reproduction and the rule you want.
