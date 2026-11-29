import { redactSecrets } from '../core/redact.js';
import { SEVERITIES } from '../core/types.js';
import type { Finding, Rule, Severity, Skill } from '../core/types.js';

/** Shared helpers for the group-A rules (AST01, AST02, AST05). */

export interface TextFile {
  path: string;
  content: string;
  lines: string[];
}

export function textFiles(skill: Skill): TextFile[] {
  const out: TextFile[] = [];
  for (const f of skill.files) {
    if (f.isText && f.content !== undefined) {
      out.push({ path: f.path, content: f.content, lines: f.content.split(/\r\n|\r|\n/) });
    }
  }
  return out;
}

export const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1);
export const dirName = (p: string): string =>
  p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
export const isMarkdown = (p: string): boolean => /\.(?:md|markdown|txt|rst)$/i.test(p);

export const clip = (s: string, n = 160): string => s.trim().slice(0, n);

export function lower(sev: Severity, steps = 1): Severity {
  const i = SEVERITIES.indexOf(sev);
  return SEVERITIES[Math.max(0, i - steps)] ?? sev;
}

export function mkFinding(
  ruleId: string,
  severity: Severity,
  message: string,
  file: string,
  line: number,
  evidence?: string,
): Finding {
  const f: Finding = { ruleId, astId: ruleId.slice(0, 5), severity, message, file, line };
  if (evidence !== undefined) f.evidence = clip(redactSecrets(evidence));
  return f;
}

export function mkRule(id: string, title: string, check: (skill: Skill) => Finding[]): Rule {
  return { id, astId: id.slice(0, 5), title, check };
}

const EXAMPLE_RE =
  /\b(?:example|e\.g\.|for instance|never|avoid|malicious|attack(?:er)?s?|detect(?:ion|ing)?|ioc|bad practice|don't run|do not run)\b/i;

/** True when the line or the previous three lines look like a "bad example" / security-education context. */
export function looksLikeExample(lines: string[], i: number): boolean {
  for (let k = Math.max(0, i - 3); k <= i; k++) {
    if (EXAMPLE_RE.test(lines[k] ?? '')) return true;
  }
  return false;
}

/** Hosts of widely used installers; `curl | sh` against these is downgraded, not ignored. */
export const INSTALLER_HOST_RE =
  /https?:\/\/(?:sh\.rustup\.rs|rustup\.rs|get\.docker\.com|brew\.sh|astral\.sh|bun\.sh|deno\.land|raw\.githubusercontent\.com\/Homebrew\/|get\.helm\.sh|install\.python-poetry\.org|sdk\.cloud\.google\.com|get\.sdkman\.io|fnm\.vercel\.app|ohmyz\.sh)/i;

const octets = (ip: string): number[] => ip.split('.').map(Number);

/** Loopback, private, link-local and unspecified IPv4 addresses (not worth flagging as raw-IP hosts). */
export function isLocalIp(ip: string): boolean {
  const [a = 0, b = 0] = octets(ip);
  return (
    a === 127 ||
    a === 10 ||
    a === 0 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254)
  );
}

/** Edit distance (Levenshtein + adjacent transposition) with a cap (returns cap+1 when exceeded). */
export function editDistance(a: string, b: string, cap = 3): number {
  if (Math.abs(a.length - b.length) > cap) return cap + 1;
  let prev2: number[] = [];
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      let v = Math.min(
        (prev[j] ?? 0) + 1,
        (cur[j - 1] ?? 0) + 1,
        (prev[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        v = Math.min(v, (prev2[j - 2] ?? 0) + 1);
      }
      cur.push(v);
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > cap) return cap + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[b.length] ?? cap + 1;
}
