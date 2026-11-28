import type { Finding, Rule, Severity, Skill } from './types.js';
import { SEVERITIES } from './types.js';

export function severityRank(s: Severity): number {
  return SEVERITIES.indexOf(s);
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function compareFindings(a: Finding, b: Finding): number {
  return (
    cmp(a.file, b.file) ||
    a.line - b.line ||
    cmp(a.ruleId, b.ruleId) ||
    severityRank(b.severity) - severityRank(a.severity) ||
    cmp(a.message, b.message)
  );
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(compareFindings);
}

/** Run every rule on every skill; a throwing rule yields a finding instead of aborting. */
export function runRules(skills: Skill[], rules: Rule[]): Finding[] {
  const out: Finding[] = [];
  for (const skill of skills) {
    for (const rule of rules) {
      try {
        out.push(...rule.check(skill));
      } catch (e) {
        out.push({
          ruleId: 'SCAN-011',
          astId: 'AST08',
          severity: 'medium',
          message: `rule ${rule.id} failed: ${e instanceof Error ? e.message : String(e)}`,
          file: skill.skillMdPath,
          line: 1,
        });
      }
    }
  }
  return sortFindings(out);
}
