import { RULES } from './rules.js';

const LEVELS = {
  high: 'error',
  medium: 'warning',
  low: 'note'
};

function levelFor(severity) {
  return LEVELS[severity] || 'warning';
}

/**
 * Convert scanner output to SARIF 2.1.0.
 * @param {{findings: object[]}} result
 * @returns {object}
 */
export function toSarif(result) {
  const rules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.message },
    help: { text: rule.help },
    defaultConfiguration: { level: levelFor(rule.severity) }
  }));

  const results = result.findings.map((finding) => ({
    ruleId: finding.ruleId,
    level: levelFor(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: {
            startLine: finding.line,
            startColumn: finding.column,
            snippet: finding.snippet ? { text: finding.snippet } : undefined
          }
        }
      }
    ]
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'aegis-agent-payment-scan',
            informationUri: 'https://github.com/nexus-genesis/aegis-vault',
            rules
          }
        },
        results
      }
    ]
  };
}

export default { toSarif };
