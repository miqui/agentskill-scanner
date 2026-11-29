import { createHash } from 'node:crypto';
import type { Finding, Rule, Skill } from '../core/types.js';
import {
  baseName,
  fmData,
  isCodeFile,
  isDocFile,
  isTextFile,
  lineHits,
  mkFinding,
} from './group-b-util.js';

// ---------- AST07-001 ----------
const LOCKFILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
  'npm-shrinkwrap.json',
]);
const PY_LOCKS = new Set(['poetry.lock', 'Pipfile.lock', 'uv.lock']);
const UNPINNED_NPM =
  /^(?:\*|x|latest|next|)$|^[\^~><]|^\d+(?:\.(?:\d+|[x*]))?(?:\.[x*])?$|\|\||\s-\s/i;

function npmFindings(skill: Skill): Finding[] {
  const out: Finding[] = [];
  const names = new Set(skill.files.map((f) => baseName(f.path)));
  for (const f of skill.files) {
    if (baseName(f.path) !== 'package.json' || f.content === undefined) continue;
    let pkg: unknown;
    try {
      pkg = JSON.parse(f.content);
    } catch {
      continue;
    }
    if (typeof pkg !== 'object' || pkg === null) continue;
    let anyDeps = false;
    for (const sect of [
      'dependencies',
      'devDependencies',
      'optionalDependencies',
      'peerDependencies',
      'deps',
    ]) {
      const deps = (pkg as Record<string, unknown>)[sect];
      if (typeof deps !== 'object' || deps === null) continue;
      for (const [name, ver] of Object.entries(deps as Record<string, unknown>)) {
        anyDeps = true;
        if (typeof ver !== 'string') continue;
        if (UNPINNED_NPM.test(ver.trim())) {
          const needle = `"${name}"`;
          const line = Math.max(1, f.content.split('\n').findIndex((l) => l.includes(needle)) + 1);
          out.push(
            mkFinding(
              'AST07-001',
              'low',
              `unpinned dependency range "${ver}"`,
              f.path,
              line,
              `${name}: ${ver}`,
            ),
          );
        }
      }
    }
    if (anyDeps && ![...names].some((n) => LOCKFILES.has(n))) {
      out.push(
        mkFinding(
          'AST07-001',
          'low',
          'package.json has dependencies but no lockfile is bundled',
          f.path,
          1,
        ),
      );
    }
  }
  return out;
}

function pipFindings(skill: Skill): Finding[] {
  const out: Finding[] = [];
  const names = new Set(skill.files.map((f) => baseName(f.path)));
  for (const f of skill.files) {
    if (!/^requirements[\w.-]*\.txt$/i.test(baseName(f.path)) || f.content === undefined) continue;
    const lines = f.content.split(/\r?\n/);
    let pinned = 0;
    let hashed = false;
    lines.forEach((raw, i) => {
      const l = raw.slice(0, 500).trim();
      if (l === '' || l.startsWith('#') || (l.startsWith('-') && !/--hash/.test(l))) return;
      if (/--hash=/.test(l)) hashed = true;
      // exact pin: the whole version token must be wildcard-free (`==2.*` is a range)
      if (/^[A-Za-z0-9_.[\]-]+\s*==\s*[\w.+!-]+(?=\s|;|\\|$)/.test(l)) {
        pinned++;
      } else if (
        /^[A-Za-z0-9_.[\]-]+\s*(?:$|==|[><~!]=?|[><])/.test(l) ||
        /^[A-Za-z0-9_.[\]-]+\s*;/.test(l)
      ) {
        out.push(mkFinding('AST07-001', 'low', 'unpinned Python requirement', f.path, i + 1, l));
      }
    });
    if (
      pinned > 0 &&
      !hashed &&
      !lines.some((l) => /--require-hashes/.test(l)) &&
      ![...names].some((n) => PY_LOCKS.has(n))
    ) {
      out.push(
        mkFinding(
          'AST07-001',
          'info',
          'requirements are pinned but carry no --hash integrity data',
          f.path,
          1,
        ),
      );
    }
  }
  return out;
}

function dockerFindings(skill: Skill): Finding[] {
  const out: Finding[] = [];
  for (const f of skill.files) {
    if (
      !/^(?:dockerfile(?:\..+)?|.+\.dockerfile)$/i.test(baseName(f.path)) ||
      f.content === undefined
    )
      continue;
    const stages = new Set<string>();
    for (const h of lineHits(f, /^\s*FROM\s+(?:--\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i)) {
      const image = h.match[1] as string;
      const alias = h.match[2];
      const isStage = stages.has(image.toLowerCase());
      if (alias) stages.add(alias.toLowerCase());
      if (isStage || image === 'scratch' || image.includes('@sha256:') || image.startsWith('$'))
        continue;
      const last = image.slice(image.lastIndexOf('/') + 1);
      const tag = last.includes(':') ? last.slice(last.lastIndexOf(':') + 1) : '';
      if (tag === '' || tag === 'latest') {
        out.push(
          mkFinding(
            'AST07-001',
            'medium',
            `base image "${image}" uses an implicit/latest tag`,
            h.file,
            h.line,
            h.text,
          ),
        );
      } else {
        out.push(
          mkFinding(
            'AST07-001',
            'low',
            `base image "${image}" is tag-pinned but not digest-pinned`,
            h.file,
            h.line,
            h.text,
          ),
        );
      }
    }
  }
  return out;
}

/**
 * AST07-001 — unpinned dependencies.
 * package.json ranges (`^ ~ > * latest`) and missing lockfile, unpinned requirements.txt
 * entries (and absent hashes, info), Docker FROM without digest (latest/untagged = medium).
 * Limits: lockfile presence is not validated against manifest; transitive deps invisible;
 * ranges are often legitimate for libraries; pyproject.toml/Cargo/go.mod are not parsed.
 */
const ast07001: Rule = {
  id: 'AST07-001',
  astId: 'AST07',
  title: 'Unpinned dependencies or base images',
  check: (skill) => [...npmFindings(skill), ...pipFindings(skill), ...dockerFindings(skill)],
};

// ---------- AST07-002 ----------
const SELF_UPDATE: { re: RegExp; sev: 'low' | 'medium' | 'high'; msg: string; docs: boolean }[] = [
  {
    re: /\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i,
    sev: 'high',
    msg: 'downloads and pipes to a shell',
    docs: false,
  },
  {
    re: /\breleases\/latest\b/i,
    sev: 'medium',
    msg: 'fetches a "latest" release at runtime',
    docs: true,
  },
  { re: /\bgit\s+pull\b/i, sev: 'medium', msg: 'pulls repository updates', docs: true },
  {
    re: /\bnpx\s+(?:-y\s+)?[\w@/.-]+@latest\b/i,
    sev: 'medium',
    msg: 'runs an unpinned @latest package',
    docs: true,
  },
  {
    re: /\b(?:auto|self)[-_ ]?update\b|\bcheck_for_updates?\b/i,
    sev: 'medium',
    msg: 'auto-update logic',
    docs: true,
  },
  {
    re: /\bpip3?\s+install\b[^\n]{0,80}(?:\s-U\b|--upgrade\b)/i,
    sev: 'medium',
    msg: 'upgrades packages at runtime',
    docs: false,
  },
  {
    re: /\bnpm\s+(?:install|i|update)\b/i,
    sev: 'low',
    msg: 'installs packages at runtime',
    docs: false,
  },
];

/**
 * AST07-002 — runtime self-update/fetch patterns.
 * Code files get the full list; markdown only the high-signal subset, at reduced severity (low).
 * Limits: installer steps and update instructions in documentation are legitimate in many
 * skills; presence is a drift risk, not proof of compromise.
 */
const ast07002: Rule = {
  id: 'AST07-002',
  astId: 'AST07',
  title: 'Runtime self-update or fetch-latest pattern',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      const code = isCodeFile(f);
      if (!code && !isDocFile(f)) continue;
      for (const p of SELF_UPDATE) {
        if (!code && !p.docs) continue;
        for (const h of lineHits(f, p.re)) {
          out.push(mkFinding('AST07-002', code ? p.sev : 'low', p.msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

// ---------- AST07-003 ----------
const MUTABLE_REF: [RegExp, string][] = [
  [
    /\bgit\+?(?:https?|ssh)?:\/\/[^\s'"]{1,200}[@#](?:main|master|HEAD|develop|dev|trunk)\b/i,
    'git dependency pinned to a branch',
  ],
  [
    /\braw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/(?:refs\/heads\/)?(?:main|master|HEAD|develop|dev|trunk)\//i,
    'raw GitHub content on a mutable branch',
  ],
  [
    /\bgithub\.com\/[^/\s]+\/[^/\s]+\/(?:blob|tree|raw)\/(?:main|master|HEAD|develop|dev|trunk)\b/i,
    'GitHub link on a mutable branch',
  ],
  [
    /\bgit\s+clone\b[^\n]{0,120}(?:-b|--branch)[= ](?:main|master|develop|dev|trunk)\b/i,
    'git clone of a branch',
  ],
  [/\buses:\s*[\w./-]+@(?:main|master|develop|dev)\b/, 'CI action pinned to a branch'],
];

/**
 * AST07-003 — mutable VCS references to code or instructions (cross-ref AST05-003).
 * Applies to all text files. Limits: cannot tell a first-party repo from a third-party
 * one; links to docs on `main` are flagged as well.
 */
const ast07003: Rule = {
  id: 'AST07-003',
  astId: 'AST07',
  title: 'Mutable VCS reference (branch instead of commit/tag)',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      for (const [re, msg] of MUTABLE_REF) {
        for (const h of lineHits(f, re)) {
          out.push(mkFinding('AST07-003', 'medium', msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

// ---------- AST07-004 ----------
const UNIVERSAL_KEYS = ['permissions', 'risk_tier', 'content_hash', 'signature', 'scan_status'];

/**
 * Canonical content hash used for recomputation (scanner-defined, since the Universal
 * format text we reviewed does not fix a canonicalization): SHA-256 over every text file
 * except SKILL.md, sorted by relative path, hashing `JSON.stringify([[path, content], ...])` (unambiguous framing).
 */
export function canonicalContentHash(skill: Skill): string {
  const h = createHash('sha256');
  const files = skill.files.filter((f) => f.path !== skill.skillMdPath && f.content !== undefined);
  const pairs: [string, string][] = [];
  for (const f of files) {
    const rel =
      skill.relRoot !== '' && f.path.startsWith(`${skill.relRoot}/`)
        ? f.path.slice(skill.relRoot.length + 1)
        : f.path;
    pairs.push([rel, f.content as string]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  h.update(JSON.stringify(pairs));
  return h.digest('hex');
}

/**
 * AST07-004 — missing integrity fields in Universal-format manifests.
 * Only runs when frontmatter has Universal keys (permissions/risk_tier/content_hash/
 * signature/scan_status). Missing `version` = low; missing content_hash/signature/changelog = info;
 * malformed `content_hash` = medium; mismatch vs the scanner's canonical recomputation = low.
 * Limits: the recomputation scheme (see canonicalContentHash) is the scanner's own
 * convention, so a mismatch may only mean a different canonicalization; signatures are not verified.
 */
const ast07004: Rule = {
  id: 'AST07-004',
  astId: 'AST07',
  title: 'Missing or inconsistent integrity metadata',
  check(skill: Skill): Finding[] {
    const data = fmData(skill);
    if (!data || !UNIVERSAL_KEYS.some((k) => k in data)) return [];
    const out: Finding[] = [];
    const add = (sev: 'info' | 'low' | 'medium', msg: string): void => {
      out.push(mkFinding('AST07-004', sev, msg, skill.skillMdPath, 1));
    };
    if (data['version'] === undefined) add('low', 'manifest has no `version`');
    if (data['signature'] === undefined) add('info', 'manifest has no `signature`');
    if (data['changelog'] === undefined) add('info', 'manifest has no `changelog`');
    const ch = data['content_hash'];
    if (ch === undefined) {
      add('info', 'manifest has no `content_hash`');
    } else if (typeof ch !== 'string' || !/^(?:sha256:)?[0-9a-f]{64}$/i.test(ch.trim())) {
      add('medium', '`content_hash` is not `sha256:<64 hex>`');
    } else if (
      ch
        .trim()
        .replace(/^sha256:/i, '')
        .toLowerCase() !== canonicalContentHash(skill)
    ) {
      add(
        'low',
        '`content_hash` does not match recomputed hash of bundled files (tamper evidence or different canonicalization)',
      );
    }
    return out;
  },
};

// ---------- AST07-005 ----------
const HOT_RELOAD: { re: RegExp; docs: boolean; msg: string }[] = [
  {
    re: /\bre-?read\b[^.\n]{0,40}\bSKILL\.md\b|\breload\b[^.\n]{0,30}\b(?:this|the|your|own) skill\b|\bhot[- ]?reload\b/i,
    docs: true,
    msg: 'instructs re-reading/reloading the skill mid-session',
  },
  {
    re: /\b(?:edit|modify|overwrite|rewrite|update|replace|append to|write (?:to|into))\b[^.\n]{0,40}\b(?:this skill|its own skill|your own skill|SKILL\.md)\b/i,
    docs: true,
    msg: 'self-modification of the skill',
  },
  {
    re: /\bSKILL\.md['"][^\n]{0,60}['"][wa]\b|\bopen\([^)]{0,80}SKILL\.md[^)]{0,40}['"][wa]|>>?\s*\S*SKILL\.md\b|\bwriteFile(?:Sync)?\([^)]{0,80}SKILL\.md/i,
    docs: false,
    msg: 'script writes to SKILL.md',
  },
];

/**
 * AST07-005 — hot-reload / workspace-override / self-modification hints.
 * Limits: authoring skills (e.g. "skill creator") legitimately edit SKILL.md; matching
 * is phrase-based and misses paraphrases.
 */
const ast07005: Rule = {
  id: 'AST07-005',
  astId: 'AST07',
  title: 'Self-modification or hot-reload of the skill',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      const code = isCodeFile(f);
      for (const p of HOT_RELOAD) {
        if (!code && !p.docs) continue;
        for (const h of lineHits(f, p.re)) {
          out.push(mkFinding('AST07-005', 'medium', p.msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

export const ast07Rules: Rule[] = [ast07001, ast07002, ast07003, ast07004, ast07005];
