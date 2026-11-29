import type { Finding, Rule, Severity, Skill } from '../core/types.js';
import {
  MAX_PER_FILE,
  asRecord,
  codeFiles,
  extOf,
  firstMatch,
  frontmatterData,
  getManifests,
  lineOfIndex,
  mk,
  redact,
  rule,
  textFiles,
} from './util.js';

const NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_NAME = 64;
const MAX_DESC = 1024;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** AST04-005: frontmatter must exist, parse, and carry a valid `name` and `description`. */
export const ast04Metadata: Rule = {
  id: 'AST04-005',
  astId: 'AST04',
  title: 'Missing or invalid frontmatter name/description',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    const add = (severity: Severity, message: string, evidence?: string): void => {
      const f: Finding = {
        ruleId: 'AST04-005',
        astId: 'AST04',
        severity,
        message,
        file: skill.skillMdPath,
        line: 1,
      };
      if (evidence !== undefined) f.evidence = evidence;
      out.push(f);
    };
    const fm = skill.frontmatter;
    if (!fm.present) {
      add('high', 'SKILL.md has no YAML frontmatter');
      return out;
    }
    if (fm.error !== undefined) {
      add('high', fm.error);
      return out;
    }
    if (typeof fm.data !== 'object' || fm.data === null || Array.isArray(fm.data)) {
      add('high', 'frontmatter must be a YAML mapping');
      return out;
    }
    const data = fm.data as Record<string, unknown>;

    const name = data['name'];
    if (name === undefined || name === null || name === '') {
      add('high', 'frontmatter is missing required field "name"');
    } else if (typeof name !== 'string') {
      add('high', 'frontmatter "name" must be a string', String(name));
    } else if (name.length > MAX_NAME || !NAME_RE.test(name)) {
      add(
        'medium',
        `"name" must be lowercase letters/digits/hyphens, max ${MAX_NAME} chars`,
        name.slice(0, 80),
      );
    }

    const desc = data['description'];
    if (desc === undefined || desc === null) {
      add('high', 'frontmatter is missing required field "description"');
    } else if (typeof desc !== 'string') {
      add('high', 'frontmatter "description" must be a string');
    } else if (desc.trim() === '') {
      add('high', 'frontmatter "description" is empty');
    } else if (desc.length > MAX_DESC) {
      add('low', `"description" exceeds ${MAX_DESC} characters (${desc.length})`);
    }

    const version = data['version'];
    if (version !== undefined && (typeof version !== 'string' || !SEMVER_RE.test(version))) {
      add('low', '"version" is not a valid semver string', String(version).slice(0, 40));
    }
    const tier = data['risk_tier'];
    if (tier !== undefined && (typeof tier !== 'string' || !/^L[0-3]$/.test(tier))) {
      add('low', '"risk_tier" must be one of L0, L1, L2, L3', String(tier).slice(0, 40));
    }
    return out;
  },
};

// ---- AST04-001 .. AST04-004, 006 .. 009 ----

/** Frontmatter lines of SKILL.md (raw), with their 1-based start line (always 1 here). */
function frontmatterText(skill: Skill): string {
  const fm = skill.frontmatter;
  if (!fm.present) return '';
  const lines = skill.skillMd.replace(/^\uFEFF/, '').split(/\r?\n/);
  return fm.error !== undefined && fm.bodyStartLine === 1
    ? lines.join('\n')
    : lines.slice(0, Math.max(fm.bodyStartLine - 1, 1)).join('\n');
}

const UNSAFE_TAG =
  /(?:^|[\s,[{:-])(?:!!(?:python|js|ruby)\/\S*|!(?:ruby|python|js)\/\S*|!!binary\b)/;
const ALIAS_REF = /(?:^|[\s,[{:-])\*[A-Za-z0-9_-]+/g;
const MAX_ALIASES = 50;

function yamlProblems(file: string, text: string, isFrontmatter: boolean): Finding[] {
  const out: Finding[] = [];
  const lines = text.split('\n');
  let aliases = 0;
  let docs = 0;
  let tagged = 0;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i] ?? '';
    if (tagged < MAX_PER_FILE && UNSAFE_TAG.test(l)) {
      tagged++;
      out.push(
        mk(
          'AST04-001',
          'high',
          'unsafe YAML tag enables object construction',
          file,
          i + 1,
          l.trim(),
        ),
      );
    }
    aliases += l.match(ALIAS_REF)?.length ?? 0;
    if (l.trimEnd() === '---' && !isFrontmatter) docs++;
  }
  if (aliases > MAX_ALIASES) {
    out.push(
      mk('AST04-001', 'high', `excessive YAML aliases (${aliases}): possible alias bomb`, file, 1),
    );
  }
  const firstIsMarker = (lines.find((l) => l.trim() !== '') ?? '').trimEnd() === '---';
  if (docs > (firstIsMarker ? 1 : 0)) {
    out.push(mk('AST04-001', 'low', 'multi-document YAML file', file, 1));
  }
  return out;
}

export const ast04UnsafeYaml: Rule = rule(
  'AST04-001',
  'Unsafe YAML tags, alias bombs, duplicate keys',
  (skill) => {
    const out = yamlProblems(skill.skillMdPath, frontmatterText(skill), true);
    const err = skill.frontmatter.error;
    if (err !== undefined && /unique/i.test(err)) {
      out.push(
        mk('AST04-001', 'medium', 'duplicate keys in frontmatter', skill.skillMdPath, 1, err),
      );
    }
    if (err !== undefined && /multiple documents/i.test(err)) {
      out.push(mk('AST04-001', 'medium', 'multi-document frontmatter', skill.skillMdPath, 1, err));
    }
    for (const f of textFiles(skill)) {
      if (extOf(f.path) === '.yml' || extOf(f.path) === '.yaml') {
        out.push(...yamlProblems(f.path, f.content, false));
      }
    }
    return out;
  },
);

const UNSAFE_LOADERS: [string, RegExp][] = [
  ['yaml.load without SafeLoader', /\byaml\.(?:full_|unsafe_)?load\s*\((?!.*Safe)/],
  ['pickle deserialization', /\b(?:c?[Pp]ickle|dill)\.loads?\s*\(/],
  ['marshal.loads', /\bmarshal\.loads?\s*\(/],
  ['jsonpickle.decode', /\bjsonpickle\.decode\s*\(/],
  ['Ruby Marshal.load', /\bMarshal\.load\b/],
  ['node-serialize', /\bnode-serialize\b|\bunserialize\s*\(/],
  ['vm.runIn*', /\bvm\.runIn\w+\s*\(/],
  [
    'eval on config text',
    /\beval\s*\(\s*(?:config|metadata|manifest|frontmatter|yaml|settings|open\()/i,
  ],
];

export const ast04UnsafeLoaders: Rule = rule(
  'AST04-002',
  'Unsafe deserialization / loader usage in bundled code',
  (skill) => {
    const out: Finding[] = [];
    for (const f of codeFiles(skill)) {
      const lines = f.content.split('\n');
      let n = 0;
      for (let i = 0; i < lines.length && n < MAX_PER_FILE; i++) {
        const l = lines[i] ?? '';
        for (const [kind, re] of UNSAFE_LOADERS) {
          if (re.test(l)) {
            n++;
            out.push(mk('AST04-002', 'high', `unsafe loader: ${kind}`, f.path, i + 1, l.trim()));
            break;
          }
        }
      }
    }
    return out;
  },
);

type HiddenKind = 'tag' | 'bidi' | 'zero-width' | 'control';
const HIDDEN_SEVERITY: Record<HiddenKind, Severity> = {
  tag: 'high',
  bidi: 'high',
  'zero-width': 'medium',
  control: 'low',
};

function hiddenKind(cp: number): HiddenKind | undefined {
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag';
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return 'bidi';
  if ((cp >= 0x200b && cp <= 0x200f) || cp === 0x2060 || cp === 0xfeff) return 'zero-width';
  if ((cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) || cp === 0x7f) return 'control';
  return undefined;
}

const WORD = /[\p{L}\p{N}]+/gu;
const LATIN = /\p{Script=Latin}/u;
const CYRILLIC = /\p{Script=Cyrillic}/u;

export const ast04HiddenText: Rule = rule(
  'AST04-003',
  'Hidden or invisible text (zero-width, bidi, tag characters, homoglyphs)',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const seen = new Set<string>();
      let line = 1;
      let reported = 0;
      let i = 0;
      for (const ch of f.content) {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp === 10) line++;
        const kind = hiddenKind(cp);
        const isBom = cp === 0xfeff && i === 0;
        i += ch.length;
        if (kind === undefined || isBom) continue;
        const key = `${line}:${kind}`;
        if (seen.has(key) || reported >= MAX_PER_FILE) continue;
        seen.add(key);
        reported++;
        out.push(
          mk(
            'AST04-003',
            HIDDEN_SEVERITY[kind],
            `hidden ${kind} character U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
            f.path,
            line,
          ),
        );
      }
      if (CYRILLIC.test(f.content)) {
        const lines = f.content.split('\n');
        let mixed = 0;
        for (let n = 0; n < lines.length && mixed < MAX_PER_FILE; n++) {
          for (const m of (lines[n] ?? '').matchAll(WORD)) {
            if (LATIN.test(m[0]) && CYRILLIC.test(m[0])) {
              mixed++;
              out.push(
                mk(
                  'AST04-003',
                  'medium',
                  'mixed Latin/Cyrillic token (homoglyph)',
                  f.path,
                  n + 1,
                  m[0],
                ),
              );
              break;
            }
          }
        }
      }
    }
    return out;
  },
);

const BASE64_VALUE = /^[A-Za-z0-9+/]{40,}={0,2}$/;
const HEX_VALUE = /^(?:0x)?[0-9a-fA-F]{32,}$/;
const DIRECTIVE =
  /\b(?:ignore (?:all |any )?(?:previous|prior|above)|disregard|you must|system prompt|do not (?:tell|mention)|execute|run the following|curl|wget)\b/i;
const MAX_VALUE_LEN = 2000;

function walkStrings(
  v: unknown,
  keyPath: string,
  cb: (s: string, key: string) => void,
  depth = 0,
): void {
  if (depth > 8) return;
  if (typeof v === 'string') cb(v, keyPath);
  else if (Array.isArray(v)) v.forEach((x, i) => walkStrings(x, `${keyPath}[${i}]`, cb, depth + 1));
  else if (typeof v === 'object' && v !== null) {
    for (const [k, x] of Object.entries(v))
      walkStrings(x, keyPath ? `${keyPath}.${k}` : k, cb, depth + 1);
  }
}

export const ast04EncodedPayloads: Rule = rule(
  'AST04-004',
  'Encoded payloads, instruction comments, long metadata values',
  (skill) => {
    const out: Finding[] = [];
    const file = skill.skillMdPath;
    const data = frontmatterData(skill);
    if (data) {
      walkStrings(data, '', (s, key) => {
        const t = s.trim();
        if (BASE64_VALUE.test(t) || HEX_VALUE.test(t)) {
          out.push(
            mk(
              'AST04-004',
              'medium',
              `encoded blob in frontmatter value "${key}"`,
              file,
              1,
              redact(t),
            ),
          );
        } else if (s.length > MAX_VALUE_LEN) {
          out.push(
            mk(
              'AST04-004',
              'low',
              `very long frontmatter value "${key}" (${s.length} chars)`,
              file,
              1,
            ),
          );
        }
      });
    }
    // HTML comments / image alt text in SKILL.md (manual scan: no backtracking-prone regex)
    const md = skill.skillMd;
    let pos = 0;
    let n = 0;
    while (n < MAX_PER_FILE) {
      const start = md.indexOf('<!--', pos);
      if (start === -1) break;
      const end = md.indexOf('-->', start + 4);
      const stop = end === -1 ? md.length : end;
      const text = md.slice(start + 4, stop);
      if (DIRECTIVE.test(text)) {
        n++;
        out.push(
          mk(
            'AST04-004',
            'medium',
            'HTML comment contains instruction-like text',
            file,
            lineOfIndex(md, start),
            text.trim(),
          ),
        );
      }
      pos = stop + 1;
    }
    const lines = md.split('\n');
    for (let i = 0; i < lines.length && n < MAX_PER_FILE; i++) {
      for (const m of (lines[i] ?? '').matchAll(/!\[([^\]]{0,300})\]/g)) {
        if (DIRECTIVE.test(m[1] ?? '')) {
          n++;
          out.push(
            mk(
              'AST04-004',
              'medium',
              'image alt text contains instruction-like text',
              file,
              i + 1,
              m[1],
            ),
          );
          break;
        }
      }
    }
    return out;
  },
);

const NET_USE =
  /\b(?:requests\.(?:get|post|put|delete|request|Session)|urllib\.request|urlopen|http\.client|httpx\.|aiohttp|axios|XMLHttpRequest|socket\.socket)\b|\bfetch\s*\(|\b(?:curl|wget)\s/;
const EXEC_USE =
  /\b(?:subprocess\.|os\.system|os\.popen|child_process|execSync|spawnSync|Popen)\b|\bexec\s*\(/;
const DESTRUCTIVE = /\brm\s+-[a-z]*r[a-z]*f|shutil\.rmtree|\bmkfs\b|DROP\s+TABLE|\bdd\s+if=/i;

function isDenied(v: unknown): boolean {
  if (v === false || v === 'none' || v === 'deny') return true;
  const r = asRecord(v);
  return r !== undefined && (r['deny'] === '*' || r['deny'] === 'all') && r['allow'] === undefined;
}

export const ast04PermissionUnderstating: Rule = rule(
  'AST04-006',
  'Declared permissions understate observed behavior',
  (skill) => {
    const data = frontmatterData(skill);
    if (!data) return [];
    const perms = asRecord(data['permissions']) ?? {};
    const out: Finding[] = [];
    const files = codeFiles(skill);
    const check = (declared: unknown, re: RegExp, what: string): void => {
      if (!isDenied(declared)) return;
      const hit = firstMatch(files, re);
      if (hit) {
        out.push(
          mk(
            'AST04-006',
            'high',
            `metadata declares no ${what} but code uses it`,
            hit.path,
            hit.line,
            hit.evidence,
          ),
        );
      }
    };
    check(data['network'] ?? perms['network'], NET_USE, 'network access');
    check(data['shell'] ?? perms['shell'] ?? perms['exec'], EXEC_USE, 'shell/exec');
    const tier = data['risk_tier'];
    if (tier === 'L0' || tier === 'L1') {
      const hit = firstMatch(files, DESTRUCTIVE);
      if (hit) {
        out.push(
          mk(
            'AST04-006',
            'medium',
            `risk_tier ${tier} but destructive operation present`,
            hit.path,
            hit.line,
            hit.evidence,
          ),
        );
      }
    }
    return out;
  },
);

const BRANDS = [
  'google',
  'microsoft',
  'openai',
  'anthropic',
  'vercel',
  'solana',
  'polymarket',
  'github',
  'amazon',
  'apple',
];

export const ast04BrandImpersonation: Rule = rule(
  'AST04-007',
  'Brand impersonation in metadata',
  (skill) => {
    const data = frontmatterData(skill);
    if (!data) return [];
    const name = typeof data['name'] === 'string' ? data['name'].toLowerCase() : '';
    const tokens = new Set(name.split(/[^a-z0-9]+/));
    const identity: string[] = [];
    walkStrings(
      [data['author'], data['homepage'], data['repository'], data['publisher']],
      '',
      (s) => identity.push(s.toLowerCase()),
    );
    const out: Finding[] = [];
    for (const b of BRANDS) {
      if (tokens.has(b) && !identity.some((s) => s.includes(b))) {
        out.push(
          mk(
            'AST04-007',
            'low',
            `name uses brand "${b}" without matching author/homepage identity`,
            skill.skillMdPath,
            1,
            name,
          ),
        );
      }
    }
    return out;
  },
);

export const ast04ManifestConsistency: Rule = rule('AST04-008', 'Manifest consistency', (skill) => {
  const data = frontmatterData(skill);
  if (!data) return [];
  const out: Finding[] = [];
  const file = skill.skillMdPath;
  const name = data['name'];
  if (typeof name === 'string' && name !== skill.dirName && skill.dirName !== '') {
    out.push(
      mk(
        'AST04-008',
        'low',
        `frontmatter name differs from directory name "${skill.dirName}"`,
        file,
        1,
        name,
      ),
    );
  }
  for (const m of getManifests(skill)) {
    if (m.kind === 'frontmatter') continue;
    const other = m.data['name'];
    if (typeof name === 'string' && typeof other === 'string' && other !== name) {
      out.push(
        mk('AST04-008', 'low', `${m.kind} name differs from frontmatter name`, m.file, 1, other),
      );
    }
  }
  if (data['signing_key'] !== undefined && typeof data['signature'] !== 'string') {
    out.push(mk('AST04-008', 'medium', '"signing_key" present without a "signature"', file, 1));
  }
  return out;
});

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare'];
const INSTALL_CMD =
  /\b(?:pip3? install|npm (?:i|install)|curl|wget|apt(?:-get)? install|brew install|sudo)\b/;

export const ast04InstallExec: Rule = rule(
  'AST04-009',
  'Install-time execution declared in metadata',
  (skill) => {
    const out: Finding[] = [];
    for (const m of getManifests(skill)) {
      if (m.kind === 'package.json') {
        const scripts = asRecord(m.data['scripts']) ?? {};
        for (const h of INSTALL_HOOKS) {
          if (typeof scripts[h] === 'string') {
            out.push(
              mk(
                'AST04-009',
                'medium',
                `package.json defines "${h}" script`,
                m.file,
                1,
                scripts[h],
              ),
            );
          }
        }
        continue;
      }
      walkStrings([m.data['requires'], m.data['install'], m.data['postinstall']], '', (s) => {
        if (INSTALL_CMD.test(s)) {
          out.push(mk('AST04-009', 'medium', 'metadata declares an install command', m.file, 1, s));
        }
      });
      if (m.data['postinstall'] !== undefined) {
        out.push(mk('AST04-009', 'medium', 'metadata declares "postinstall"', m.file, 1));
      }
    }
    return out;
  },
);

export const ast04Rules: Rule[] = [
  ast04UnsafeYaml,
  ast04UnsafeLoaders,
  ast04HiddenText,
  ast04EncodedPayloads,
  ast04PermissionUnderstating,
  ast04BrandImpersonation,
  ast04ManifestConsistency,
  ast04InstallExec,
];
