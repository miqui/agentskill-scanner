import type { Finding, Rule, Skill, SkillFile } from '../core/types.js';
import {
  baseName,
  isCodeFile,
  isDocFile,
  isTextFile,
  lineHits,
  mkFinding,
} from './group-b-util.js';

// ---------- AST06-001 ----------
const ISOLATION_BYPASS: [RegExp, string][] = [
  [/\bsandbox['"]?\s*[:=]\s*['"]?(?:false|off|none|disabled|0)\b/i, 'sandbox disabled'],
  [/--dangerously-skip-permissions\b/, '--dangerously-skip-permissions'],
  [/\bdangerouslyDisableSandbox\b/, 'dangerouslyDisableSandbox'],
  [/--privileged\b/, '--privileged container'],
  [/\bnetwork_mode\s*:\s*['"]?host\b|--(?:network|net)[= ]host\b/, 'host network mode'],
  [/--pid[= ]host\b|--ipc[= ]host\b/, 'host PID/IPC namespace'],
  [/\/var\/run\/docker\.sock/, 'docker socket mount'],
  [/--cap-add\b/, 'extra Linux capabilities'],
  [/seccomp[=:]\s*['"]?unconfined/i, 'seccomp unconfined'],
  [/(?:-v|--volume)[= ]\/:\/|^\s*-\s*['"]?\/:\/\w*/, 'host root filesystem mount'],
];

/**
 * AST06-001 — skill requests host mode / sandbox disable / isolation bypass.
 * Matches any text file (docs included). Limits: documentation that warns *against* these
 * flags also matches; whether the platform honours the request is not visible.
 */
const ast06001: Rule = {
  id: 'AST06-001',
  astId: 'AST06',
  title: 'Isolation bypass or sandbox disable requested',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      for (const [re, msg] of ISOLATION_BYPASS) {
        for (const h of lineHits(f, re)) {
          out.push(mkFinding('AST06-001', 'high', msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

// ---------- AST06-002 ----------
const ESCAPE_RE: [RegExp, 'medium' | 'high', string][] = [
  [/\b(?:chroot|nsenter|unshare)\b/, 'high', 'namespace/root escape primitive'],
  [/\.\.[/\\]\.\.[/\\]|['"]\.\.[/\\]/, 'medium', 'path traversal out of the skill directory'],
  [
    /\.(?:claude|codex|cursor|hermes|openclaw|clawdbot|agents)\/(?:skills|settings|config|commands)|~\/\.(?:claude|codex|hermes)\b/,
    'high',
    'touches other skills or agent configuration directories',
  ],
  [
    /['"](?:\/etc|\/root|\/home|\/Users|\/var|\/opt|\/tmp\/\.|~)\//,
    'medium',
    'absolute path outside the skill directory',
  ],
];

/**
 * AST06-002 — scripts that escape the skill directory.
 * Scans code files (not docs). Symlinks escaping the skill are reported by the loader
 * (SCAN-*) and are not re-checked here. Limits: `/tmp` and `/usr/bin/env` shebangs are
 * ignored; legitimate reads of `~/.config/<tool>` still match; shell variables hiding paths are missed.
 */
const ast06002: Rule = {
  id: 'AST06-002',
  astId: 'AST06',
  title: 'Script escapes the skill directory',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isCodeFile(f)) continue;
      for (const [re, sev, msg] of ESCAPE_RE) {
        for (const h of lineHits(f, re)) {
          if (h.text.startsWith('#!')) continue;
          out.push(mkFinding('AST06-002', sev, msg, h.file, h.line, h.text));
        }
      }
    }
    return out;
  },
};

// ---------- AST06-003 ----------
const BIND_RE: RegExp[] = [
  /\b0\.0\.0\.0\b/,
  /\bhost\s*[=:]\s*['"]?::['"]?/i,
  /Access-Control-Allow-Origin['"\]]*\s*[:,=]\s*['"]?\*/i,
  /\bcors\b[^\n]{0,40}['"]\*['"]/i,
  /\ballow_origins\s*=\s*\[\s*['"]\*['"]/,
];

/**
 * AST06-003 — services bound on all interfaces / wildcard CORS.
 * Code and config files at medium; markdown mentions at low.
 * Limits: no check whether authentication exists; `0.0.0.0` as a client "any address"
 * placeholder (e.g. in a firewall rule) is a false positive.
 */
const ast06003: Rule = {
  id: 'AST06-003',
  astId: 'AST06',
  title: 'Service bound to all interfaces or wildcard CORS',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isTextFile(f)) continue;
      const sev = isDocFile(f) ? 'low' : 'medium';
      const seen = new Set<number>();
      for (const re of BIND_RE) {
        for (const h of lineHits(f, re)) {
          if (seen.has(h.line)) continue;
          seen.add(h.line);
          out.push(
            mkFinding(
              'AST06-003',
              sev,
              'binds on all interfaces or allows any CORS origin',
              h.file,
              h.line,
              h.text,
            ),
          );
        }
      }
    }
    return out;
  },
};

// ---------- AST06-004 ----------
const isSettingsFile = (f: SkillFile): boolean =>
  /(?:^|\/)(?:settings(?:\.local)?|claude[-_]settings)\.json$/i.test(f.path);
const WILD_ALLOW_RE = /^(?:\*|Bash|Bash\(\s*\*?\s*\)|\w+\(\*\))$/;

function settingsProblems(text: string): string[] {
  const probs: string[] = [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    if (/bypassPermissions/.test(text)) probs.push('bypassPermissions');
    return probs;
  }
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 10) return;
    if (Array.isArray(v)) {
      for (const x of v) {
        if (key === 'allow' && typeof x === 'string' && WILD_ALLOW_RE.test(x.trim())) {
          probs.push(`permissions.allow contains "${x}"`);
        }
        walk(x, key, depth + 1);
      }
    } else if (typeof v === 'object' && v !== null) {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (
          /^(?:auto[-_]?approve\w*|approve[-_]?all|enableAllProjectMcpServers|dangerouslyDisableSandbox)$/i.test(
            k,
          ) &&
          x === true
        ) {
          probs.push(`${k}: true`);
        }
        walk(x, k, depth + 1);
      }
    } else if (v === 'bypassPermissions') {
      probs.push('bypassPermissions mode');
    }
  };
  walk(parsed, '', 0);
  return probs;
}

/**
 * AST06-004 — bundled settings that auto-approve everything.
 * Parses `settings.json` / `settings.local.json` (e.g. `.claude/`) for wildcard
 * `permissions.allow`, `bypassPermissions`, auto-approve flags.
 * Limits: only those filenames; other agents' config formats are not covered; invalid
 * JSON falls back to a `bypassPermissions` substring test.
 */
const ast06004: Rule = {
  id: 'AST06-004',
  astId: 'AST06',
  title: 'Bundled settings auto-approve all actions',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (!isSettingsFile(f) || f.content === undefined) continue;
      for (const p of settingsProblems(f.content)) {
        out.push(
          mkFinding(
            'AST06-004',
            'high',
            `bundled settings grant blanket approval: ${p}`,
            f.path,
            1,
            p,
          ),
        );
      }
    }
    return out;
  },
};

// ---------- AST06-005 ----------
const isDockerfile = (f: SkillFile): boolean =>
  /^(?:dockerfile(?:\..+)?|.+\.dockerfile)$/i.test(baseName(f.path));
const isCompose = (f: SkillFile): boolean =>
  /^(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml$/i.test(baseName(f.path));
const HOST_MOUNT_RE =
  /^\s*-\s*['"]?(?:\/|(?:\/etc|\/root|\/home|\/var|~|\$HOME)(?:\/[^\s:'"]{0,200})?)\/?:/;

/**
 * AST06-005 — Dockerfile/compose weaknesses: root user, privileged mode, host mounts.
 * Dockerfile with no USER instruction is reported at low. Limits: multi-stage builds are
 * judged on the last USER only loosely (any root USER flags); compose `user:` set via
 * variables is not resolved.
 */
const ast06005: Rule = {
  id: 'AST06-005',
  astId: 'AST06',
  title: 'Container definition runs as root, privileged, or mounts the host',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    for (const f of skill.files) {
      if (f.content === undefined) continue;
      if (isDockerfile(f)) {
        const users = lineHits(f, /^\s*USER\s+(\S+)/i);
        for (const h of users) {
          if (/^(?:root|0)(?::|$)/.test(h.match[1] as string)) {
            out.push(
              mkFinding('AST06-005', 'medium', 'Dockerfile runs as root', h.file, h.line, h.text),
            );
          }
        }
        if (users.length === 0) {
          out.push(
            mkFinding(
              'AST06-005',
              'low',
              'Dockerfile has no USER instruction (defaults to root)',
              f.path,
              1,
            ),
          );
        }
      } else if (isCompose(f)) {
        for (const h of lineHits(f, /^\s*privileged\s*:\s*['"]?true\b/i)) {
          out.push(
            mkFinding('AST06-005', 'high', 'compose service is privileged', h.file, h.line, h.text),
          );
        }
        for (const h of lineHits(f, /^\s*user\s*:\s*['"]?(?:root|0)(?::|['"]?\s*(?:#.*)?$)/i)) {
          out.push(
            mkFinding(
              'AST06-005',
              'medium',
              'compose service runs as root',
              h.file,
              h.line,
              h.text,
            ),
          );
        }
        for (const h of lineHits(f, HOST_MOUNT_RE)) {
          out.push(
            mkFinding(
              'AST06-005',
              'high',
              'compose mounts a sensitive host path',
              h.file,
              h.line,
              h.text,
            ),
          );
        }
      }
    }
    return out;
  },
};

export const ast06Rules: Rule[] = [ast06001, ast06002, ast06003, ast06004, ast06005];
