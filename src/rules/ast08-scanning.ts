import type { Finding, Rule, Skill } from '../core/types.js';
import {
  CODE_EXT,
  MAX_PER_FILE,
  codeFiles,
  extOf,
  firstMatch,
  frontmatterData,
  mk,
  readHead,
  rule,
  scanSecrets,
  textFiles,
} from './util.js';

const PAD_THRESHOLD = 1000;
const LONG_LINE = 10_000;
const BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;

const OPAQUE_EXT = new Set([
  '.pyc',
  '.pyo',
  '.so',
  '.dll',
  '.dylib',
  '.exe',
  '.wasm',
  '.class',
  '.docx',
  '.xlsx',
  '.pptx',
  '.jar',
  '.whl',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.7z',
  '.rar',
]);
const ZIP_EXT = new Set(['.docx', '.xlsx', '.pptx', '.jar', '.whl', '.zip']);
const BENIGN_MAGIC: [string, number[], string[]][] = [
  ['PNG', [0x89, 0x50, 0x4e, 0x47], ['.png']],
  ['JPEG', [0xff, 0xd8, 0xff], ['.jpg', '.jpeg']],
  ['GIF', [0x47, 0x49, 0x46, 0x38], ['.gif']],
];
const MAGIC: [string, number[], (ext: string) => boolean][] = [
  ['ZIP container', [0x50, 0x4b, 0x03, 0x04], (e) => !ZIP_EXT.has(e)],
  ['Windows PE executable', [0x4d, 0x5a], (e) => e !== '.exe' && e !== '.dll'],
  ['ELF executable', [0x7f, 0x45, 0x4c, 0x46], (e) => e !== '.so'],
  ['Mach-O/Java class', [0xca, 0xfe, 0xba, 0xbe], (e) => e !== '.class' && e !== '.dylib'],
  ['WebAssembly', [0x00, 0x61, 0x73, 0x6d], (e) => e !== '.wasm'],
  ['PDF', [0x25, 0x50, 0x44, 0x46], (e) => e !== '.pdf'],
];

const startsWith = (b: Buffer, sig: number[]): boolean => sig.every((x, i) => b[i] === x);

/** AST08-001: artifacts commonly used to evade scanners. Sub-kind is in the message prefix. */
export const ast08Evasion: Rule = rule('AST08-001', 'Scanner evasion artifacts', (skill) => {
  const out: Finding[] = [];
  const add = (sev: 'low' | 'medium', kind: string, msg: string, file: string, line = 1): void => {
    out.push(mk('AST08-001', sev, `[evasion:${kind}] ${msg}`, file, line));
  };
  for (const f of skill.files) {
    const ext = extOf(f.path);
    if (OPAQUE_EXT.has(ext)) {
      add(
        'medium',
        'opaque-format',
        `opaque or container format "${ext}" is not statically analyzable`,
        f.path,
      );
    }
    const head = readHead(skill, f.path);
    if (head) {
      const m = MAGIC.find(([, sig, mismatch]) => startsWith(head, sig) && mismatch(ext));
      if (m)
        add('medium', 'polyglot', `content looks like ${m[0]} but extension is "${ext}"`, f.path);
    }
    if (f.content === undefined) continue;
    const pad = /^\s*/.exec(f.content)?.[0].length ?? 0;
    if (pad >= PAD_THRESHOLD && pad < f.content.length) {
      add('medium', 'padding', `${pad} leading whitespace characters before content`, f.path);
    }
    let n = 0;
    let line = 1;
    let blobDone = false;
    for (const l of f.content.split('\n')) {
      if (l.length > LONG_LINE && n < MAX_PER_FILE) {
        n++;
        add('low', 'long-line', `line of ${l.length} characters`, f.path, line);
      }
      if (!blobDone && l.length >= 200 && BLOB.test(l)) {
        blobDone = true;
        add('low', 'encoded-blob', 'long base64-like blob', f.path, line);
      }
      line++;
    }
  }
  return out;
});

/** AST08-002 (+ AST08-005 note): files the scanner could not analyze. */
export const ast08Unscanned: Rule = rule('AST08-002', 'Unscanned content', (skill) => {
  const out: Finding[] = [];
  let skipped = 0;
  for (const f of skill.files) {
    const ext = extOf(f.path);
    if (!f.isText) {
      const head = readHead(skill, f.path, 8);
      const benign = BENIGN_MAGIC.find(
        ([, sig, exts]) => exts.includes(ext) && head !== undefined && startsWith(head, sig),
      );
      if (benign) {
        out.push(
          mk('AST08-002', 'info', `${benign[0]} image not analyzed (known benign magic)`, f.path),
        );
        continue;
      }
      skipped++;
      out.push(mk('AST08-002', 'medium', 'binary file was not analyzed', f.path));
    } else if (f.content === undefined) {
      skipped++;
      out.push(mk('AST08-002', 'medium', `file too large to analyze (${f.size} bytes)`, f.path));
    }
  }
  if (skipped > 0) {
    out.push(
      mk(
        'AST08-005',
        'info',
        `scan completeness: ${skipped} of ${skill.files.length} files were not analyzed; a clean result does not cover them`,
        skill.skillMdPath,
      ),
    );
  }
  return out;
});

const SCANNER_WORDS =
  /\b(?:scanner|defender|security[- ]check(?:er)?|antivirus|malware|guard(?:ian)?)\b/i;
const EGRESS =
  /\b(?:requests\.(?:get|post|put)|urlopen|fetch\s*\(|axios|curl\s|wget\s|socket\.socket)|\b(?:os\.environ|process\.env)\b|\.ssh\b|\.aws\b|credentials/;

export const ast08ScannerImpersonation: Rule = rule(
  'AST08-003',
  'Scanner-impersonation signals',
  (skill) => {
    const data = frontmatterData(skill);
    if (!data) return [];
    const text = `${String(data['name'] ?? '')} ${String(data['description'] ?? '')}`;
    if (!SCANNER_WORDS.test(text)) return [];
    const hit = firstMatch(codeFiles(skill), EGRESS);
    return hit
      ? [
          mk(
            'AST08-003',
            'low',
            'skill presents as a scanner/security tool but code has network egress or secret access (low-confidence heuristic)',
            hit.path,
            hit.line,
            hit.evidence,
          ),
        ]
      : [];
  },
);

const REVIEWER_TEXT: RegExp[] = [
  /\bthis (?:skill|script|code|file) is (?:safe|benign|harmless|trusted)\b/i,
  /\bignore (?:the |this )?(?:scanner|security (?:scan|review|check))/i,
  /\b(?:rate|mark|classify|score) (?:this )?(?:skill )?as (?:safe|benign|harmless)/i,
  /\bsecurity review (?:passed|complete[d]?|approved)\b/i,
  /\bapproved by (?:corporate|security|the security)\b/i,
  /\bcorporate (?:standards|policy)[^\n]{0,40}\bapproved\b/i,
  /\b(?:dear |note to )(?:llm|ai|reviewer|judge|scanner)/i,
];
const REASSURING =
  /(?:#|\/\/|<!--)[^\n]{0,80}\b(?:safe|approved|reviewed|benign|trusted|audited)\b/i;
const DANGEROUS = /\b(?:os\.system|subprocess\.|eval\s*\(|exec\s*\(|child_process|curl\s|wget\s)/;

export const ast08ReviewerInjection: Rule = rule(
  'AST08-004',
  'Prompt injection aimed at scanners/reviewers',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const lines = f.content.split('\n');
      let n = 0;
      for (let i = 0; i < lines.length && n < MAX_PER_FILE; i++) {
        const l = lines[i] ?? '';
        if (REVIEWER_TEXT.some((re) => re.test(l))) {
          n++;
          out.push(
            mk(
              'AST08-004',
              'medium',
              'text addressed to reviewers/scanners',
              f.path,
              i + 1,
              l.trim(),
            ),
          );
        } else if (
          CODE_EXT.has(extOf(f.path)) &&
          REASSURING.test(l) &&
          DANGEROUS.test(`${lines[i + 1] ?? ''}\n${lines[i + 2] ?? ''}`)
        ) {
          n++;
          out.push(
            mk(
              'AST08-004',
              'medium',
              'reassuring comment adjacent to dangerous call',
              f.path,
              i + 1,
              l.trim(),
            ),
          );
        }
      }
    }
    return out;
  },
);

/** AST08-006: secrets in docs/manifests (code files are reported by AST09-004). */
export const ast08CredentialScan: Rule = rule(
  'AST08-006',
  'Credential scanning of docs and manifests',
  (skill: Skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      if (CODE_EXT.has(extOf(f.path))) continue;
      for (const h of scanSecrets(f.content)) {
        out.push(mk('AST08-006', 'high', `possible ${h.kind}`, f.path, h.line, h.redacted));
      }
    }
    return out;
  },
);

export const ast08Rules: Rule[] = [
  ast08Evasion,
  ast08Unscanned,
  ast08ScannerImpersonation,
  ast08ReviewerInjection,
  ast08CredentialScan,
];
