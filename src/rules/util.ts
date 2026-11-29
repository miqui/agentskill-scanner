import { closeSync, openSync, readSync } from 'node:fs';
import path from 'node:path';
import { redactSecrets } from '../core/redact.js';
import type { Finding, Rule, Severity, Skill } from '../core/types.js';

/** Max findings a single rule reports per file, to bound output on hostile input. */
export const MAX_PER_FILE = 20;

export const CODE_EXT = new Set([
  '.py',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.sh',
  '.bash',
  '.zsh',
  '.rb',
  '.go',
  '.ps1',
  '.pl',
  '.php',
  '.lua',
]);

export function extOf(p: string): string {
  return path.posix.extname(p).toLowerCase();
}

export function mk(
  ruleId: string,
  severity: Severity,
  message: string,
  file: string,
  line = 1,
  evidence?: string,
): Finding {
  const f: Finding = { ruleId, astId: ruleId.slice(0, 5), severity, message, file, line };
  if (evidence !== undefined) f.evidence = redactSecrets(evidence).slice(0, 120);
  return f;
}

export function rule(id: string, title: string, check: (skill: Skill) => Finding[]): Rule {
  return { id, astId: id.slice(0, 5), title, check };
}

export interface TextFile {
  path: string;
  content: string;
}

export function textFiles(skill: Skill): TextFile[] {
  const out: TextFile[] = [];
  for (const f of skill.files) {
    if (f.isText && f.content !== undefined) out.push({ path: f.path, content: f.content });
  }
  return out;
}

export function codeFiles(skill: Skill): TextFile[] {
  return textFiles(skill).filter((f) => CODE_EXT.has(extOf(f.path)));
}

/** Path relative to the skill directory. */
export function relToSkill(skill: Skill, p: string): string {
  return skill.relRoot !== '' && p.startsWith(skill.relRoot + '/')
    ? p.slice(skill.relRoot.length + 1)
    : p;
}

export function lineOfIndex(text: string, index: number): number {
  let line = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) line++;
  return line;
}

export function asRecord(v: unknown): Record<string, unknown> | undefined {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

export function frontmatterData(skill: Skill): Record<string, unknown> | undefined {
  return skill.frontmatter.error === undefined ? asRecord(skill.frontmatter.data) : undefined;
}

export interface Manifest {
  /** Path relative to the scan root. */
  file: string;
  kind: 'frontmatter' | 'skill.json' | 'manifest.json' | 'package.json';
  data: Record<string, unknown>;
}

const JSON_MANIFESTS = ['skill.json', 'manifest.json', 'package.json'] as const;

/** SKILL.md frontmatter plus top-level skill.json / manifest.json / package.json. */
export function getManifests(skill: Skill): Manifest[] {
  const out: Manifest[] = [];
  const fm = frontmatterData(skill);
  if (fm) out.push({ file: skill.skillMdPath, kind: 'frontmatter', data: fm });
  for (const f of skill.files) {
    const rel = relToSkill(skill, f.path);
    const kind = JSON_MANIFESTS.find((k) => k === rel);
    if (kind === undefined || f.content === undefined) continue;
    try {
      const d = asRecord(JSON.parse(f.content));
      if (d) out.push({ file: f.path, kind, data: d });
    } catch {
      /* unparseable manifest: reported by other rules */
    }
  }
  return out;
}

/** First line matching `re` (single line, no g flag needed) across files. */
export function firstMatch(
  files: TextFile[],
  re: RegExp,
): { path: string; line: number; evidence: string } | undefined {
  for (const f of files) {
    const lines = f.content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i] ?? '';
      if (re.test(l)) return { path: f.path, line: i + 1, evidence: l.trim() };
    }
  }
  return undefined;
}

/** Read the first bytes of a file inside the skill; undefined on any error. */
export function readHead(skill: Skill, filePath: string, n = 8): Buffer | undefined {
  try {
    const fd = openSync(path.join(skill.root, relToSkill(skill, filePath)), 'r');
    try {
      const buf = Buffer.alloc(n);
      const got = readSync(fd, buf, 0, n, 0);
      return buf.subarray(0, got);
    } finally {
      closeSync(fd);
    }
  } catch {
    return undefined;
  }
}

// ---- secret detection (shared by AST08-006 and AST09-004) ----

const VENDOR: [string, RegExp][] = [
  ['AWS access key id', /\bAKIA[0-9A-Z]{16}\b/],
  ['GitHub token', /\bgh[pousr]_[A-Za-z0-9]{36}\b/],
  ['GitHub fine-grained token', /\bgithub_pat_[A-Za-z0-9_]{50,100}\b/],
  ['OpenAI-style API key', /\bsk-[A-Za-z0-9_-]{32,100}\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{20,100}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['private key block', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/],
];
const GENERIC =
  /(?:api[_-]?key|secret|token|passw(?:or)?d)["']?\s{0,5}[:=]\s{0,5}["']?([A-Za-z0-9/+_.-]{20,200})/i;
const PLACEHOLDER = /example|your|xxxx|changeme|placeholder|dummy|sample|\$\{|<[a-z_-]+>/i;

export function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function redact(s: string): string {
  return s.length <= 8 ? '****' : `${s.slice(0, 4)}…[redacted ${s.length} chars]`;
}

export interface SecretHit {
  line: number;
  kind: string;
  redacted: string;
}

export function scanSecrets(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length && hits.length < MAX_PER_FILE; i++) {
    const l = lines[i] ?? '';
    let found = false;
    for (const [kind, re] of VENDOR) {
      const m = re.exec(l);
      if (m) {
        hits.push({ line: i + 1, kind, redacted: redact(m[0]) });
        found = true;
        break;
      }
    }
    if (found) continue;
    const g = GENERIC.exec(l);
    const val = g?.[1];
    if (val !== undefined && !PLACEHOLDER.test(l) && entropy(val) >= 3.5) {
      hits.push({ line: i + 1, kind: 'high-entropy credential assignment', redacted: redact(val) });
    }
  }
  return hits;
}
