/**
 * Heuristic rules for agent payment code.
 *
 * These are first-pass checks — they reduce review time, they do not replace a
 * security audit. Every finding includes the file/line and a concrete fix.
 */

const JS_EXTENSIONS = ['.js', '.mjs', '.cjs', '.ts', '.tsx'];
const SOL_EXTENSIONS = ['.sol'];

function lineOf(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function columnOf(content, index) {
  const lastNewline = content.lastIndexOf('\n', index - 1);
  return index - lastNewline;
}

function snippetOf(content, index) {
  const start = content.lastIndexOf('\n', index - 1) + 1;
  let end = content.indexOf('\n', index);
  if (end === -1) end = content.length;
  return content.slice(start, end).trim().slice(0, 240);
}

function finding(rule, file, content, index, message) {
  return {
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    message: message || rule.message,
    help: rule.help,
    file,
    line: lineOf(content, index),
    column: columnOf(content, index),
    snippet: snippetOf(content, index)
  };
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isCommentLine(line) {
  const trimmed = line.trim();
  return trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
}

export const RULES = [
  {
    id: 'APG001',
    name: 'hardcoded-secret',
    severity: 'high',
    message: 'Hardcoded key material or a secret written to logs.',
    help: 'Load keys from a secret manager or an encrypted envelope; never commit or log private key material.',
    extensions: [...JS_EXTENSIONS, ...SOL_EXTENSIONS],
    detect(file, content) {
      const out = [];
      const assignment = /\b(?:private[_-]?key|secret[_-]?key|mnemonic|seed[_-]?phrase)\b\s*[:=]\s*['"`](?:0x)?[0-9a-fA-F]{32,}['"`]/gi;
      let match;
      while ((match = assignment.exec(content)) !== null) {
        out.push(finding(this, file, content, match.index));
      }
      const logged = /\b(?:console|logger)\.\w+\s*\([^)\n]*\b(?:privateKey|private_key|secretKey|secret_key|mnemonic)\b/gi;
      while ((match = logged.exec(content)) !== null) {
        out.push(finding(this, file, content, match.index, 'Secret material appears to be written to logs.'));
      }
      return out;
    }
  },
  {
    id: 'APG002',
    name: 'missing-spend-limit',
    severity: 'medium',
    message: 'Payment amount comes from the request without a visible spend limit.',
    help: 'Enforce per-transaction and daily limits on-chain (or in a server-side policy engine) before moving funds.',
    extensions: [...JS_EXTENSIONS],
    detect(file, content) {
      if (!/\b(?:transfer|transferFrom|sendTransaction|sendRawTransaction|pay|payment|x402)\b/i.test(content)) {
        return [];
      }
      const amountFromRequest = /\b(?:req|request|ctx\.request|body)\s*(?:\.\s*(?:body|query|params))?\s*\.\s*amount\b|\bamount\s*=\s*(?:req|request|ctx)\b/i;
      const match = amountFromRequest.exec(content);
      if (!match) return [];
      if (/\b(?:MAX_|maxAmount|maxPerTx|perTx|dailyLimit|dailyCap|spendLimit|spendCap|limit|cap)\b/i.test(content)) {
        return [];
      }
      return [finding(this, file, content, match.index)];
    }
  },
  {
    id: 'APG003',
    name: 'in-memory-replay-protection',
    severity: 'medium',
    message: 'Replay protection uses an in-memory Set/Map and may reset on restart.',
    help: 'Persist used nonces in a durable store (database, Redis, or on-chain) before accepting a payment.',
    extensions: [...JS_EXTENSIONS],
    detect(file, content) {
      const declaration = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+(?:Set|Map)\s*\(\s*\)/g;
      const out = [];
      let match;
      while ((match = declaration.exec(content)) !== null) {
        const name = match[1];
        if (!/(?:nonce|used|seen|processed|replay)/i.test(name)) continue;
        const usage = new RegExp(`\\b${escapeRegExp(name)}\\s*\\.\\s*(?:has|add|set|get)\\s*\\(`);
        if (!usage.test(content)) continue;
        if (/\b(?:redis|sqlite|postgres|mongo|database|db\.|store|persist|localStorage|sessionStorage)\b/i.test(content)) {
          continue;
        }
        out.push(finding(this, file, content, match.index));
      }
      return out;
    }
  },
  {
    id: 'APG004',
    name: 'unchecked-token-transfer',
    severity: 'medium',
    message: 'ERC-20 transfer result is not checked.',
    help: 'Require the transfer/transferFrom return value (or use SafeERC20) and fail closed on false.',
    extensions: [...JS_EXTENSIONS, ...SOL_EXTENSIONS],
    detect(file, content) {
      const out = [];
      const statement = /(?:^|[;{}]\s*)([^;{}\n]*\.transfer(?:From)?\s*\([^;]*\)\s*;)/g;
      let match;
      while ((match = statement.exec(content)) !== null) {
        const body = match[1];
        if (isCommentLine(body)) continue;
        if (/\brequire\s*\(/.test(body)) continue;
        if (/\bbool\s+\w+\s*=/.test(body)) continue;
        if (/\bif\s*\(/.test(body)) continue;
        if (/\b(?:const|let|var)\s+\w+\s*=/.test(body)) continue;
        out.push(finding(this, file, content, match.index + match[0].indexOf(body)));
      }
      return out;
    }
  },
  {
    id: 'APG005',
    name: 'signature-without-domain',
    severity: 'medium',
    message: 'Signature signing/verification has no visible domain separation.',
    help: 'Bind signatures to chainId, verifying contract, and purpose (EIP-712 domain or an explicit domain separator).',
    extensions: [...JS_EXTENSIONS, ...SOL_EXTENSIONS],
    detect(file, content, extension) {
      const hasDomain = /\b(?:domain|chainId|chain_id|verifyingContract|DOMAIN_SEPARATOR|domainSeparator|EIP712)\b/.test(content);
      if (hasDomain) return [];
      if (JS_EXTENSIONS.includes(extension)) {
        const match = /\b(?:signMessage|signTypedData|personal_sign)\s*\(/.exec(content);
        return match ? [finding(this, file, content, match.index)] : [];
      }
      // A verifier that only recovers from a precomputed digest cannot know how
      // the digest was built; only flag contracts that hash message fields
      // themselves and still omit a domain separator.
      if (!/\bkeccak256\s*\(/.test(content)) return [];
      const match = /\becrecover\s*\(/.exec(content);
      return match ? [finding(this, file, content, match.index)] : [];
    }
  },
  {
    id: 'APG006',
    name: 'unbound-payment-hash',
    severity: 'high',
    message: 'Payment/authorization hash does not visibly bind amount, recipient, chain, and nonce.',
    help: 'Hash a canonical tuple of (amount, recipient, chainId, nonce, purpose); include every field in the signed preimage.',
    extensions: [...JS_EXTENSIONS, ...SOL_EXTENSIONS],
    detect(file, content, extension) {
      if (!/\b(?:payment|mandate|authorization|x402|spend)\b/i.test(content)) return [];
      const out = [];
      if (JS_EXTENSIONS.includes(extension)) {
        const pattern = /\b(?:sha256|keccak256|hash)\s*\(\s*(?:JSON\.stringify\s*\(\s*)?(?:payload|body|req\.body|request\.body|message)\b/g;
        let match;
        while ((match = pattern.exec(content)) !== null) {
          if (/\b(?:amount|recipient|to|chainId|nonce|purpose)\b/.test(match[0])) continue;
          out.push(finding(this, file, content, match.index));
        }
        return out;
      }
      const pattern = /keccak256\s*\(\s*abi\.encodePacked\s*\(([^)]*)\)/g;
      let match;
      while ((match = pattern.exec(content)) !== null) {
        const args = match[1].split(',').filter((arg) => arg.trim().length > 0).length;
        // A single-field hash (e.g. amount only) is unambiguously unbound. Two
        // or more fields are left to human review to keep false positives down.
        if (args > 1) continue;
        out.push(finding(this, file, content, match.index));
      }
      return out;
    }
  }
];

export const RULE_IDS = RULES.map((rule) => rule.id);
