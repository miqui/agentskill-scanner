import type { Finding, Rule, ScanResult, Severity } from '../core/types.js';
import { VERSION } from '../version.js';

const LEVEL: Record<Severity, string> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.0',
  low: '3.0',
  info: '0.5',
};

const SCAN_RULES: Record<string, string> = {
  'SCAN-001': 'Unreadable directory',
  'SCAN-002': 'Directory depth limit reached',
  'SCAN-003': 'Symlink not followed',
  'SCAN-004': 'Special file skipped',
  'SCAN-005': 'File count limit reached',
  'SCAN-006': 'File exceeds size limit',
  'SCAN-007': 'Binary file not analyzable',
  'SCAN-008': 'Unreadable file',
  'SCAN-009': 'Invalid scan target',
  'SCAN-010': 'No SKILL.md found',
  'SCAN-011': 'Rule execution error',
};

export function formatSarif(r: ScanResult, rules: Rule[]): string {
  const known = new Map<string, { title: string; astId: string }>();
  for (const rule of rules) known.set(rule.id, { title: rule.title, astId: rule.astId });
  for (const [id, title] of Object.entries(SCAN_RULES)) known.set(id, { title, astId: 'AST08' });
  const used = [...new Set(r.findings.map((f) => f.ruleId))].sort();
  const sarifRules = used.map((id) => {
    const k = known.get(id);
    return {
      id,
      name: id,
      shortDescription: { text: k?.title ?? id },
      properties: { tags: ['security', ...(k ? [k.astId] : [])] },
    };
  });
  const result = (f: Finding): Record<string, unknown> => ({
    ruleId: f.ruleId,
    ruleIndex: used.indexOf(f.ruleId),
    level: LEVEL[f.severity],
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: {
            startLine: Math.max(1, f.line),
            ...(f.evidence !== undefined ? { snippet: { text: f.evidence } } : {}),
          },
        },
      },
    ],
    properties: {
      astId: f.astId,
      severity: f.severity,
      'security-severity': SECURITY_SEVERITY[f.severity],
    },
  });
  const doc = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'agentskill-scanner',
            version: VERSION,
            rules: sarifRules,
          },
        },
        results: r.findings.map(result),
      },
    ],
  };
  return JSON.stringify(doc, null, 2) + '\n';
}
