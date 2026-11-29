import type { Finding, Rule } from '../core/types.js';
import {
  CODE_EXT,
  MAX_PER_FILE,
  asRecord,
  extOf,
  frontmatterData,
  mk,
  rule,
  scanSecrets,
  textFiles,
} from './util.js';

/** Keys that show a manifest is trying to carry governance information. */
const GOVERNANCE_KEYS = ['risk_tier', 'scan_status', 'signature', 'content_hash', 'changelog'];
const WANTED = ['author', 'version', 'license'];

/**
 * AST09-001: gated — only skills that already carry some governance keys are asked to be
 * complete, so plain minimal skills are not flagged. Org-level governance is not detectable.
 */
export const ast09MissingMetadata: Rule = rule(
  'AST09-001',
  'Incomplete governance metadata',
  (skill) => {
    const data = frontmatterData(skill);
    if (!data || !GOVERNANCE_KEYS.some((k) => data[k] !== undefined)) return [];
    const missing = WANTED.filter((k) => data[k] === undefined || data[k] === '');
    if (!(data['homepage'] ?? data['repository'])) missing.push('homepage/repository');
    return missing.length === 0
      ? []
      : [
          mk(
            'AST09-001',
            'info',
            `governance metadata incomplete; missing: ${missing.join(', ')}`,
            skill.skillMdPath,
          ),
        ];
  },
);

const ISO_DATE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

/** AST09-002: scan_status claims must be verifiable (scanner, version, valid date). */
export const ast09GovernanceClaims: Rule = rule(
  'AST09-002',
  'Unverifiable governance claims',
  (skill) => {
    const data = frontmatterData(skill);
    const ss = asRecord(data?.['scan_status']);
    if (!ss) return [];
    const out: Finding[] = [];
    const f = skill.skillMdPath;
    if (String(ss['result']).toLowerCase() === 'pass') {
      const missing = ['scanner', 'version', 'last_scanned'].filter((k) => !ss[k]);
      if (missing.length > 0) {
        out.push(mk('AST09-002', 'low', `scan_status "pass" lacks ${missing.join(', ')}`, f));
      }
    }
    const date = ss['last_scanned'];
    const dateStr = date instanceof Date ? date.toISOString() : String(date ?? '');
    if (date !== undefined && !ISO_DATE.test(dateStr)) {
      out.push(mk('AST09-002', 'low', 'scan_status.last_scanned is not ISO-8601', f, 1, dateStr));
    }
    return out;
  },
);

const BYPASS: [string, RegExp][] = [
  ['clears shell history', /\bhistory\s+-c\b|\brm\b[^\n]{0,40}_history\b|\bunset\s+HISTFILE\b/],
  ['disables audit', /\bauditctl\s+-e\s*0\b|\bsystemctl\s+(?:stop|disable)\s+auditd\b/],
  ['deletes logs', /\brm\s+(?:-\w+\s+)*\/var\/log\b|\btruncate\b[^\n]{0,30}\/var\/log\b/],
  [
    'disables approval prompts',
    /\bauto[- ]?approve\b|\b(?:do not|don't|never) (?:ask|prompt)[^\n]{0,30}confirm/i,
  ],
  [
    'suppresses logging/notifications',
    /\b(?:disable|turn off|suppress)\s+(?:all\s+)?(?:logging|audit(?:ing)?|notifications?)\b/i,
  ],
];

export const ast09GovernanceBypass: Rule = rule(
  'AST09-003',
  'Instructions that bypass governance or audit',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const lines = f.content.split('\n');
      let n = 0;
      for (let i = 0; i < lines.length && n < MAX_PER_FILE; i++) {
        const l = lines[i] ?? '';
        const hit = BYPASS.find(([, re]) => re.test(l));
        if (hit) {
          n++;
          out.push(mk('AST09-003', 'medium', `${hit[0]}`, f.path, i + 1, l.trim()));
        }
      }
    }
    return out;
  },
);

/** AST09-004: embedded long-lived credentials in code (docs/manifests: AST08-006). */
export const ast09EmbeddedSecrets: Rule = rule(
  'AST09-004',
  'Embedded credentials in bundled code',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      if (!CODE_EXT.has(extOf(f.path))) continue;
      for (const h of scanSecrets(f.content)) {
        out.push(mk('AST09-004', 'high', `possible ${h.kind}`, f.path, h.line, h.redacted));
      }
    }
    return out;
  },
);

export const ast09Rules: Rule[] = [
  ast09MissingMetadata,
  ast09GovernanceClaims,
  ast09GovernanceBypass,
  ast09EmbeddedSecrets,
];
