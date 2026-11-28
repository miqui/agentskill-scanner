import type { ScanResult } from '../core/types.js';

export function formatText(r: ScanResult): string {
  const lines: string[] = [];
  for (const f of r.findings) {
    lines.push(`${f.file}:${f.line}  ${f.severity.toUpperCase()}  ${f.ruleId}  ${f.message}`);
    if (f.evidence !== undefined) lines.push(`    evidence: ${f.evidence}`);
  }
  const n = r.findings.length;
  const s = r.skills.length;
  lines.push(`${n} finding${n === 1 ? '' : 's'} in ${s} skill${s === 1 ? '' : 's'}`);
  return lines.join('\n') + '\n';
}
