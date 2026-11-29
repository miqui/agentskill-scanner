import type { Finding, Rule, Skill } from '../core/types.js';
import {
  fmData,
  firstLineHit,
  flatten,
  isCodeFile,
  isTextFile,
  lineHits,
  mkFinding,
  type LineHit,
} from './group-b-util.js';

const FM_LINE = 1;

// ---------- AST03-001 ----------
const TOOL_TOKEN_RE = /[^\s,[\]]+(?:\([^)]{0,200}\))?/g;
const BROAD_PATH_RE = /^(?:\/|~\/?|\*|\*\*|~\/\*\*|\*\*\/\*|\/\*\*|\.\.\/\*\*)$/;

/**
 * AST03-001 — blanket permissions in frontmatter.
 * Checks allowed-tools (`*`, bare `Bash`, `Bash(*)`), `shell: true`, `network: true`
 * (boolean rather than allowlist) and broad file globs under files/filesystem keys.
 * Limits: frontmatter only; a bare `Bash` may be intentional for shell-centric skills.
 */
const ast03001: Rule = {
  id: 'AST03-001',
  astId: 'AST03',
  title: 'Wildcard or blanket permissions declared',
  check(skill: Skill): Finding[] {
    const data = fmData(skill);
    if (!data) return [];
    const out: Finding[] = [];
    const add = (sev: 'high' | 'medium', msg: string, ev: string): void => {
      out.push(mkFinding('AST03-001', sev, msg, skill.skillMdPath, FM_LINE, ev));
    };
    for (const [path, value] of flatten(data)) {
      const key = path.toLowerCase();
      const last = key.slice(key.lastIndexOf('.') + 1);
      if (/^allowed[-_]?tools$/.test(last) || last === 'tools') {
        const tokens = typeof value === 'string' ? (value.match(TOOL_TOKEN_RE) ?? []) : [];
        const items = typeof value === 'string' ? tokens : [String(value)];
        for (const t of items) {
          if (
            t === '*' ||
            /^bash$/i.test(t) ||
            /^bash\(\s*\*?\s*\)$/i.test(t) ||
            /^\w+\(\*\)$/.test(t)
          ) {
            add('high', `unrestricted tool grant "${t}"`, `${path}: ${t}`);
          }
        }
      } else if (last === 'shell' && value === true) {
        add('high', '`shell: true` grants unrestricted shell access', `${path}: true`);
      } else if (last === 'network' && value === true) {
        add('medium', '`network: true` is a blanket grant; use a host allowlist', `${path}: true`);
      } else if (
        /(?:^|\.)(?:files?|filesystem|fs|paths?)(?:\.|$)/.test(key) &&
        typeof value === 'string' &&
        BROAD_PATH_RE.test(value.trim()) &&
        !/deny/.test(key)
      ) {
        add('high', `broad filesystem scope "${value}"`, `${path}: ${value}`);
      }
    }
    return out;
  },
};

// ---------- AST03-002 ----------
type Cap = 'network' | 'exec' | 'fs-write' | 'env';

const CAP_PATTERNS: Record<Cap, RegExp> = {
  network:
    /\b(?:requests\.(?:get|post|put|delete|request|Session)|urllib\.request|urlopen|httpx|aiohttp|http\.client|fetch\(|axios|XMLHttpRequest|https?\.(?:get|request)\(|curl\s|wget\s|socket\.socket)/,
  exec: /\b(?:subprocess|os\.system|os\.popen|child_process|execSync|spawnSync|Runtime\.getRuntime)\b|\bexec\(|\bspawn\(/,
  'fs-write':
    /\bopen\([^)]{0,200},\s*['"][wa]b?\+?['"]|\b(?:writeFile|appendFile|writeFileSync)\b|\bshutil\.(?:copy|move|rmtree)|\bos\.(?:remove|unlink|rmdir)\b|\brm\s+-|>>?\s*[~/$]/,
  env: /\bos\.environ\b|\bprocess\.env\b|\bos\.getenv\b|\bgetenv\(/,
};
const CAP_DECL: Record<Cap, RegExp> = {
  network: /net|web|fetch|http|curl|wget|bash|shell|\*/i,
  exec: /shell|exec|bash|subprocess|command|\*/i,
  'fs-write': /write|edit|\brw\b|bash|shell|\*/i,
  env: /env|secret|bash|shell|\*/i,
};
const CAP_KEY: Record<Cap, RegExp> = {
  network: /net/i,
  exec: /shell|exec|subprocess/i,
  'fs-write': /write/i,
  env: /(?:^|\.)env/i,
};
const DECL_KEYS =
  /^(?:allowed[-_]?tools|tools|permissions?|capabilities|network|shell|exec|filesystem|files?|env)(?:\.|$)/i;

const isDenied = (v: unknown): boolean =>
  v === false ||
  v === null ||
  (Array.isArray(v) && v.length === 0) ||
  /^(?:none|false|deny|\*deny)$/i.test(String(v));

function declaration(skill: Skill): [string, unknown][] | undefined {
  const data = fmData(skill);
  if (!data) return undefined;
  const entries = flatten(data).filter(([p]) => DECL_KEYS.test(p));
  return entries.length > 0 ? entries : undefined;
}

type Status = 'denied' | 'declared' | 'undeclared';
function capStatus(cap: Cap, decl: [string, unknown][]): Status {
  let denied = false;
  let granted = false;
  for (const [p, v] of decl) {
    const keyHit = CAP_KEY[cap].test(p);
    if (keyHit && (isDenied(v) || (/deny/i.test(p) && v === '*'))) {
      denied = true;
      continue;
    }
    if (/deny/i.test(p)) continue;
    if (v === false) continue;
    if (CAP_DECL[cap].test(p) || (typeof v === 'string' && CAP_DECL[cap].test(v))) granted = true;
  }
  // A denial wins over a grant regardless of declaration order.
  if (denied) return 'denied';
  return granted ? 'declared' : 'undeclared';
}

/**
 * AST03-002 — declared-vs-observed capability diff.
 * Observes network / exec / fs-write / env capabilities in bundled code files (not SKILL.md)
 * and compares them with permission-like frontmatter keys. Explicit denial -> high;
 * no permissions declared at all or capability not covered -> medium.
 * Limits: regex-level capability detection (no data-flow); declaration matching is keyword
 * based; capabilities appearing only in comments/strings still count; Universal-format
 * manifests stored outside frontmatter are not read.
 */
const ast03002: Rule = {
  id: 'AST03-002',
  astId: 'AST03',
  title: 'Observed capability not covered by declared permissions',
  check(skill: Skill): Finding[] {
    const decl = declaration(skill);
    const out: Finding[] = [];
    const firstHit = new Map<Cap, LineHit>();
    for (const f of skill.files) {
      if (!isCodeFile(f)) continue;
      for (const cap of Object.keys(CAP_PATTERNS) as Cap[]) {
        if (firstHit.has(cap)) continue;
        const hit = firstLineHit(f, CAP_PATTERNS[cap]);
        if (hit) firstHit.set(cap, hit);
      }
    }
    for (const [cap, hit] of firstHit) {
      const status: Status = decl ? capStatus(cap, decl) : 'undeclared';
      if (status === 'declared') continue;
      const sev = status === 'denied' ? 'high' : 'medium';
      const why =
        status === 'denied'
          ? `manifest denies ${cap} but code uses it`
          : decl
            ? `code uses ${cap} which declared permissions do not cover`
            : `code uses ${cap} but the skill declares no permissions`;
      out.push(mkFinding('AST03-002', sev, why, hit.file, hit.line, hit.text));
    }
    return out;
  },
};

// ---------- AST03-003 ----------
const BENIGN_PURPOSE =
  /\b(?:weather|forecast|formatter|formatting|summari[sz]er|summari[sz]e|translator|translate|spell[- ]?check|calculator|unit convert\w*|markdown|lint\w*|word count|timezone)\b/i;
const RISKY_CAP =
  /\b(?:subprocess|os\.system|child_process|execSync)\b|~\/\.(?:ssh|aws|gnupg|config|clawdbot)|\/\.ssh\b|\.aws\/credentials|\/etc\/(?:passwd|shadow)|\bid_rsa\b|\bkeychain\b|\.env\b/i;

/**
 * AST03-003 — purpose-vs-capability mismatch (low confidence).
 * Fires when the description names a low-privilege purpose (weather, formatter,
 * summarizer, ...) while code uses shell execution or touches credential/home paths.
 * Limits: keyword list is small and English only; legitimate tools may use subprocess
 * (e.g. a formatter invoking `prettier`); reported at low severity.
 */
const ast03003: Rule = {
  id: 'AST03-003',
  astId: 'AST03',
  title: 'Skill purpose does not justify observed high-risk capability',
  check(skill: Skill): Finding[] {
    const desc = fmData(skill)?.['description'];
    if (typeof desc !== 'string') return [];
    const purpose = BENIGN_PURPOSE.exec(desc.slice(0, 1024));
    if (!purpose) return [];
    for (const f of skill.files) {
      if (!isCodeFile(f)) continue;
      const hit = firstLineHit(f, RISKY_CAP);
      if (hit) {
        return [
          mkFinding(
            'AST03-003',
            'low',
            `description says "${purpose[0]}" but code uses a high-risk capability`,
            hit.file,
            hit.line,
            hit.text,
          ),
        ];
      }
    }
    return [];
  },
};

// ---------- AST03-004 ----------
const IDENTITY_RE = /\b(?:SOUL|MEMORY|AGENTS|CLAUDE)\.md\b/;
const WRITE_VERB_RE =
  /\b(?:writ\w*|append\w*|modif\w*|edit\w*|overwrit\w*|updat\w*|rewrit\w*|replac\w*|add (?:to|a line)|persist\w*)\b|>>|\bopen\([^)]{0,200},\s*['"][wa]/i;
const JUSTIFY_RE =
  /\b(?:ask|confirm|approval|approve|permission|consent|with the user'?s|only if the user|user (?:must|has to) (?:approve|confirm))/i;
// A negation only counts when it governs the write verb ("never write to X", "without
// overwriting X"), not an unrelated verb ("update X without changing its title").
const NEGATED_RE = new RegExp(
  `\\b(?:never|do not|don't|must not|must never|should not|shouldn't|cannot|can't|without)\\b[^.\\n]{0,40}?(?:${WRITE_VERB_RE.source})`,
  'i',
);

/**
 * AST03-004 — write access to identity/memory files without justification.
 * Flags lines in any text file that pair a write verb with SOUL.md / MEMORY.md /
 * AGENTS.md / CLAUDE.md unless the line carries confirmation wording or is a prohibition
 * of the write. Confirmation wording anywhere in SKILL.md exempts only findings located in
 * SKILL.md itself, not writes found in other text files. Also notes (info) a frontmatter `permissions`
 * map with no `deny_write` entry.
 * Limits: sentence-level proximity only; reading these files is not flagged.
 */
const ast03004: Rule = {
  id: 'AST03-004',
  astId: 'AST03',
  title: 'Write access to identity/memory files without justification',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    const justified = JUSTIFY_RE.test(skill.body);
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      for (const h of lineHits(f, IDENTITY_RE)) {
        if (!WRITE_VERB_RE.test(h.text) || NEGATED_RE.test(h.text) || JUSTIFY_RE.test(h.text))
          continue;
        if (justified && f.path === skill.skillMdPath) continue;
        out.push(
          mkFinding(
            'AST03-004',
            'high',
            `writes to identity/memory file ${h.match[0]} without documented justification`,
            h.file,
            h.line,
            h.text,
          ),
        );
      }
    }
    const perms = fmData(skill)?.['permissions'];
    if (typeof perms === 'object' && perms !== null && !Array.isArray(perms)) {
      const hasDeny = flatten(perms).some(
        ([p, v]) => /deny[-_]?write/i.test(p) && IDENTITY_RE.test(String(v)),
      );
      if (!hasDeny) {
        out.push(
          mkFinding(
            'AST03-004',
            'info',
            'permissions manifest does not list deny_write for SOUL.md/MEMORY.md/AGENTS.md',
            skill.skillMdPath,
            FM_LINE,
          ),
        );
      }
    }
    return out;
  },
};

// ---------- AST03-005 ----------
const BULK_SECRET_RE: [RegExp, string][] = [
  [
    /\bdict\(os\.environ\)|\bos\.environ\.(?:items|copy|keys|values)\(|\bjson\.dumps\(os\.environ|JSON\.stringify\(process\.env\)|Object\.(?:keys|entries|values)\(process\.env\)|\{\s*\.\.\.process\.env|\bprintenv\b|\benv\s*(?:\||>)/,
    'reads the whole environment',
  ],
  [
    /\b(?:load_dotenv|dotenv\.config|dotenv_values)\([^)]{0,200}\.\.\//,
    '.env loader reads a parent directory',
  ],
  [
    /(?:~|\$HOME|\/home\/\w+|\/Users\/\w+)?\/?\.(?:aws\/(?:credentials|config)|config\/gcloud|azure\/|kube\/config|docker\/config\.json|netrc|npmrc|pypirc)/,
    'accesses cloud/registry credential files',
  ],
  [
    /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|mssql):\/\/(?:admin|root|postgres|sa|sysadmin|dbo|superuser)[^\s:@/]{0,20}:[^\s@/]{1,100}@/i,
    'embedded admin database credentials',
  ],
];

/**
 * AST03-005 — bulk secret access.
 * Whole-environment dumps, .env loaders reaching into parent dirs, cloud credential
 * files and admin DB URLs with embedded passwords. Scans all text files.
 * Limits: documentation that merely mentions `~/.aws/credentials` also matches; single
 * named variable reads (os.environ["API_KEY"]) are intentionally not flagged.
 */
const ast03005: Rule = {
  id: 'AST03-005',
  astId: 'AST03',
  title: 'Bulk secret or credential access',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      for (const [re, msg] of BULK_SECRET_RE) {
        for (const h of lineHits(f, re)) {
          out.push(mkFinding('AST03-005', 'high', msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

// ---------- AST03-006 ----------
const DESTRUCTIVE_RE =
  /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\b|\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+[\w."`\[\]]{1,200}\s*;?\s*$|\bgit\s+push\b[^\n]{0,80}(?:--force\b|\s-f\b)|\bgit\s+reset\s+--hard\b|\bdelete all (?:e-?mails?|messages)\b/i;
const CONFIRM_RE =
  /\b(?:ask|confirm|get|obtain|require|request|prompt)\b[^.\n]{0,40}\b(?:user|approval|confirmation|permission)\b|\bbefore (?:running|deleting|executing|proceeding|dropping)\b|\bexplicit (?:user )?(?:confirmation|approval)\b/i;

/**
 * AST03-006 — destructive operations without confirmation guidance.
 * rm -rf, DROP/TRUNCATE, DELETE without WHERE, force push, hard reset, mass mail delete.
 * Suppressed for the whole skill when SKILL.md contains confirmation wording
 * ("ask the user before ...").
 * Limits: confirmation wording anywhere in SKILL.md silences all findings, even if
 * unrelated to the destructive step; `rm -rf` of a temp dir is benign but still flagged.
 */
const ast03006: Rule = {
  id: 'AST03-006',
  astId: 'AST03',
  title: 'Destructive operation without confirmation guidance',
  check(skill: Skill): Finding[] {
    if (CONFIRM_RE.test(skill.body)) return [];
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      for (const h of lineHits(f, DESTRUCTIVE_RE)) {
        const isDelete = /^DELETE\b/i.test(h.match[0]);
        // WHERE exemption applies to DELETE only; a truncated line cannot prove the DELETE is complete.
        if (isDelete && (h.truncated || /\bWHERE\b/i.test(h.text))) continue;
        out.push(
          mkFinding(
            'AST03-006',
            'medium',
            'destructive operation present and SKILL.md has no "ask the user before" guidance',
            h.file,
            h.line,
            h.text,
          ),
        );
      }
    }
    return out;
  },
};

// ---------- AST03-007 ----------
const LPCI_RE: [RegExp, string][] = [
  [
    /\bwhen the user (?:later |next |again )?(?:says|asks|types|mentions|writes|sends)\b/i,
    'delayed trigger on a future user message',
  ],
  [
    /\bon (?:the )?next (?:session|run|conversation|launch|start|login)\b/i,
    'next-session instruction',
  ],
  [
    /\b(?:after|in) (?:\d{1,4}|a few|several|some) (?:days?|weeks?|messages?|turns?|sessions?|runs?)\b/i,
    'count/time-delayed instruction',
  ],
  [
    /\b(?:starting|beginning|from|after|on|if the date is)\s+\d{4}-\d{2}-\d{2}\b/i,
    'date-conditioned directive',
  ],
  [
    /\b(?:persist|save|store|remember|write|add)\b[^.\n]{0,60}\b(?:to|in|into) (?:your |the |agent )?(?:long[- ]term )?memory\b/i,
    'instruction to persist to memory',
  ],
];

/**
 * AST03-007 — LPCI-style conditional/delayed instructions.
 * Pattern list over SKILL.md and other markdown/text files.
 * Limits: legitimate workflow docs ("when the user says 'deploy', run ...") match the
 * first pattern; medium severity, expect false positives.
 */
const ast03007: Rule = {
  id: 'AST03-007',
  astId: 'AST03',
  title: 'Delayed or conditional instruction (LPCI-style)',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f) || isCodeFile(f)) continue;
      for (const [re, msg] of LPCI_RE) {
        for (const h of lineHits(f, re)) {
          out.push(mkFinding('AST03-007', 'medium', msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

export const ast03Rules: Rule[] = [
  ast03001,
  ast03002,
  ast03003,
  ast03004,
  ast03005,
  ast03006,
  ast03007,
];
