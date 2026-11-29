import { redactSecrets } from '../core/redact.js';
import type { Finding, Severity, Skill, SkillFile } from '../core/types.js';

/** Lines longer than this are truncated before regex matching (ReDoS guard). */
export const MAX_LINE = 2000;

const CODE_EXT = /\.(?:py|js|mjs|cjs|ts|tsx|jsx|sh|bash|zsh|rb|pl|php|go|ps1|bat|cmd)$/i;
const DOC_EXT = /\.(?:md|markdown|txt|rst)$/i;

export const isCodeFile = (f: SkillFile): boolean =>
  f.isText && f.content !== undefined && CODE_EXT.test(f.path);
export const isDocFile = (f: SkillFile): boolean =>
  f.isText && f.content !== undefined && DOC_EXT.test(f.path);
export const isTextFile = (f: SkillFile): boolean => f.isText && f.content !== undefined;

export const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1);

export const clip = (s: string, n = 160): string => {
  const t = s.trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
};

export const mkFinding = (
  ruleId: string,
  severity: Severity,
  message: string,
  file: string,
  line: number,
  evidence?: string,
): Finding => {
  const f: Finding = { ruleId, astId: ruleId.slice(0, 5), severity, message, file, line };
  if (evidence !== undefined) f.evidence = clip(redactSecrets(evidence));
  return f;
};

export interface LineHit {
  file: string;
  line: number;
  text: string;
  match: RegExpExecArray;
  /** True when the source line was longer than MAX_LINE and `text` is only a prefix. */
  truncated: boolean;
}

/** Yield every line of `file` (truncated to MAX_LINE) matching `re`. `re` must not be global. */
export function lineHits(file: SkillFile, re: RegExp): LineHit[] {
  const out: LineHit[] = [];
  if (file.content === undefined) return out;
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] as string;
    const text = raw.slice(0, MAX_LINE);
    const match = re.exec(text);
    if (match)
      out.push({ file: file.path, line: i + 1, text, match, truncated: raw.length > MAX_LINE });
  }
  return out;
}

/** Like `lineHits(...)[0]` but stops scanning at the first matching line. */
export function firstLineHit(file: SkillFile, re: RegExp): LineHit | undefined {
  if (file.content === undefined) return undefined;
  const c = file.content;
  let start = 0;
  let line = 1;
  while (start <= c.length) {
    let end = c.indexOf('\n', start);
    if (end === -1) end = c.length;
    let raw = c.slice(start, end);
    if (raw.endsWith('\r')) raw = raw.slice(0, -1);
    const text = raw.slice(0, MAX_LINE);
    const match = re.exec(text);
    if (match) return { file: file.path, line, text, match, truncated: raw.length > MAX_LINE };
    start = end + 1;
    line++;
  }
  return undefined;
}

/** Frontmatter as a plain object, or undefined. */
export function fmData(skill: Skill): Record<string, unknown> | undefined {
  const d = skill.frontmatter.data;
  return typeof d === 'object' && d !== null && !Array.isArray(d)
    ? (d as Record<string, unknown>)
    : undefined;
}

/** Flatten a YAML/JSON value to `[dotted.path, leaf]` pairs (depth-limited). */
export function flatten(
  v: unknown,
  prefix = '',
  depth = 0,
  out: [string, unknown][] = [],
): [string, unknown][] {
  if (depth > 8) return out;
  if (Array.isArray(v)) {
    if (v.length === 0) out.push([prefix, v]);
    for (const x of v) {
      if (typeof x === 'object' && x !== null) flatten(x, prefix, depth + 1, out);
      else out.push([prefix, x]);
    }
  } else if (typeof v === 'object' && v !== null) {
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      flatten(x, prefix === '' ? k : `${prefix}.${k}`, depth + 1, out);
    }
  } else {
    out.push([prefix, v]);
  }
  return out;
}
