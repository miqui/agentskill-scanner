import type { Finding, Rule, Severity } from '../core/types.js';
import { baseName, dirName, editDistance, mkFinding, mkRule, textFiles } from './util-a.js';
import type { TextFile } from './util-a.js';

/**
 * Manifest-level supply-chain checks. Stateless: no registry lookups. Typosquat detection uses
 * small bundled popular-package lists (edit distance), so it is low-confidence by design.
 * Skipped: go.mod typosquats, transitive deps, AST02-006 hash recomputation, AST02-007.
 */

type Eco = 'npm' | 'pypi' | 'ruby';
const POPULAR: Record<Eco, readonly string[]> = {
  npm: [
    'lodash',
    'express',
    'react',
    'react-dom',
    'axios',
    'chalk',
    'commander',
    'moment',
    'request',
    'debug',
    'async',
    'underscore',
    'webpack',
    'typescript',
    'eslint',
    'jquery',
    'vue',
    'next',
    'dotenv',
    'uuid',
    'yargs',
    'bluebird',
    'glob',
    'minimist',
    'rimraf',
    'colors',
    'fs-extra',
    'node-fetch',
    'cross-env',
    'prettier',
    'jest',
    'mocha',
    'chai',
    'socket.io',
    'mongoose',
    'redis',
    'puppeteer',
    'playwright',
    'ytdl-core',
    'youtube-dl',
    'body-parser',
    'cors',
    'inquirer',
    'ora',
    'zod',
    'vite',
    'rxjs',
    'tslib',
  ],
  pypi: [
    'requests',
    'numpy',
    'pandas',
    'flask',
    'django',
    'urllib3',
    'boto3',
    'pyyaml',
    'setuptools',
    'cryptography',
    'pillow',
    'beautifulsoup4',
    'scipy',
    'matplotlib',
    'selenium',
    'pytest',
    'jinja2',
    'click',
    'colorama',
    'openai',
    'anthropic',
    'tensorflow',
    'torch',
    'sqlalchemy',
    'httpx',
    'aiohttp',
    'pydantic',
    'python-dateutil',
    'certifi',
    'six',
    'idna',
    'attrs',
    'rich',
    'typer',
    'fastapi',
    'uvicorn',
    'psycopg2',
    'redis',
    'lxml',
    'paramiko',
    'youtube-dl',
    'yt-dlp',
  ],
  ruby: [
    'rails',
    'rake',
    'nokogiri',
    'rspec',
    'devise',
    'puma',
    'sinatra',
    'bundler',
    'rack',
    'thor',
    'faraday',
  ],
};

const isReq = (p: string): boolean => /^requirements[\w.-]*\.txt$/i.test(baseName(p));
const isClaudeSettings = (p: string): boolean =>
  /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(p);
const LOCKFILES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
  'poetry.lock',
  'Pipfile.lock',
  'uv.lock',
  'Gemfile.lock',
  'go.sum',
];

function parseJson(f: TextFile): Record<string, unknown> | undefined {
  try {
    const v: unknown = JSON.parse(f.content);
    return typeof v === 'object' && v !== null && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
function npmDeps(pkg: Record<string, unknown>): [string, string][] {
  const out: [string, string][] = [];
  for (const k of DEP_FIELDS) {
    const d = pkg[k];
    if (typeof d !== 'object' || d === null) continue;
    for (const [n, v] of Object.entries(d as Record<string, unknown>)) {
      if (typeof v === 'string') out.push([n, v]);
    }
  }
  return out;
}

/** Find the 1-based line where a quoted JSON key/value first appears (best effort). */
const lineOf = (f: TextFile, needle: string): number => {
  const i = f.lines.findIndex((l) => l.includes(needle));
  return i < 0 ? 1 : i + 1;
};

interface Dep {
  name: string;
  spec: string;
  line: number;
}

function parseDeps(f: TextFile): { eco: Eco; deps: Dep[] } | undefined {
  const b = baseName(f.path);
  if (b === 'package.json') {
    const pkg = parseJson(f);
    if (!pkg) return undefined;
    return {
      eco: 'npm',
      deps: npmDeps(pkg).map(([name, spec]) => ({ name, spec, line: lineOf(f, `"${name}"`) })),
    };
  }
  if (isReq(f.path)) {
    const deps: Dep[] = [];
    f.lines.forEach((l, i) => {
      const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]\n]{0,60}\])?\s*([^#;\n]{0,80})/.exec(l);
      if (m && !l.trim().startsWith('-'))
        deps.push({ name: m[1] ?? '', spec: (m[3] ?? '').trim(), line: i + 1 });
    });
    return { eco: 'pypi', deps };
  }
  if (b === 'pyproject.toml') {
    const deps: Dep[] = [];
    let section = '';
    let inArray = false;
    f.lines.forEach((l, i) => {
      const sec = /^\s*\[([^\]\n]{1,80})\]\s*$/.exec(l);
      if (sec) {
        section = sec[1] ?? '';
        inArray = false;
        return;
      }
      if (
        /^\s*(?:dependencies|requires)\s*=\s*\[/.test(l) ||
        (/^\s*[\w-]{1,40}\s*=\s*\[\s*$/.test(l) && /dependencies/.test(section))
      ) {
        inArray = !l.includes(']') || /\[\s*$/.test(l);
      }
      if (inArray || /^\s*(?:dependencies|requires)\s*=\s*\[/.test(l)) {
        for (const m of l.matchAll(
          /"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]"\n]{0,60}\])?\s*([^"\n]{0,80})"/g,
        )) {
          deps.push({ name: m[1] ?? '', spec: (m[2] ?? '').trim(), line: i + 1 });
        }
        if (l.includes(']') && !/\[\s*$/.test(l)) inArray = false;
      } else if (/poetry\.(?:dev-)?dependencies|group\.[\w-]+\.dependencies/.test(section)) {
        const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.{1,120})$/.exec(l);
        if (m && m[1] !== 'python')
          deps.push({ name: m[1] ?? '', spec: (m[2] ?? '').trim(), line: i + 1 });
      }
    });
    return { eco: 'pypi', deps };
  }
  if (b === 'Gemfile') {
    const deps: Dep[] = [];
    f.lines.forEach((l, i) => {
      const m = /^\s*gem\s+['"]([^'"\n]{1,80})['"]\s*(.{0,120})$/.exec(l);
      if (m) deps.push({ name: m[1] ?? '', spec: (m[2] ?? '').trim(), line: i + 1 });
    });
    return { eco: 'ruby', deps };
  }
  return undefined;
}

const normName = (n: string): string => n.toLowerCase().replace(/[_.]/g, '-');

// ---------------------------------------------------------------- AST02-001
const ast02001 = mkRule(
  'AST02-001',
  'Typosquatted dependency (low confidence; bundled popular list)',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const parsed = parseDeps(f);
      if (!parsed) continue;
      const popular = POPULAR[parsed.eco];
      const popNorm = popular.map(normName);
      for (const d of parsed.deps) {
        if (d.name.startsWith('@')) continue;
        if (/[^\u0000-\u007f]/.test(d.name)) {
          out.push(
            mkFinding(
              'AST02-001',
              'high',
              `Dependency name "${d.name}" contains non-ASCII (homoglyph) characters`,
              f.path,
              d.line,
              d.name,
            ),
          );
          continue;
        }
        const n = normName(d.name);
        if (n.length < 4 || popNorm.includes(n)) continue;
        const cap = n.length >= 8 ? 2 : 1;
        for (let k = 0; k < popNorm.length; k++) {
          const p = popNorm[k] ?? '';
          const dist = editDistance(n, p, cap);
          if (dist >= 1 && dist <= cap) {
            const sev: Severity = dist === 1 ? 'medium' : 'low';
            out.push(
              mkFinding(
                'AST02-001',
                sev,
                `Dependency "${d.name}" is within edit distance ${dist} of popular package "${popular[k] ?? p}"`,
                f.path,
                d.line,
                d.name,
              ),
            );
            break;
          }
        }
      }
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST02-002
const LIFECYCLE = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'preprepare',
  'postprepare',
];
const RISKY_CMD =
  /\b(?:curl|wget|sh\s+-c|bash|eval|base64|powershell|nc|ncat)\b|https?:\/\/|\bnode\s+-e\b/i;
const ast02002 = mkRule(
  'AST02-002',
  'Install-time execution hooks (FP: native-build postinstall)',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const b = baseName(f.path);
      if (b === 'package.json') {
        const pkg = parseJson(f);
        const scripts = pkg?.['scripts'];
        if (typeof scripts === 'object' && scripts !== null) {
          for (const [k, v] of Object.entries(scripts as Record<string, unknown>)) {
            if (!LIFECYCLE.includes(k) || typeof v !== 'string') continue;
            out.push(
              mkFinding(
                'AST02-002',
                RISKY_CMD.test(v) ? 'high' : 'medium',
                `package.json "${k}" lifecycle script runs on install: ${v.slice(0, 80)}`,
                f.path,
                lineOf(f, `"${k}"`),
                v,
              ),
            );
          }
        }
      } else if (b === 'setup.py') {
        const cm = f.lines.findIndex((l) => /\bcmdclass\b/.test(l));
        if (cm >= 0) {
          const net = /\b(?:urlopen|urllib|requests\.|subprocess|os\.system|socket)\b/.test(
            f.content,
          );
          out.push(
            mkFinding(
              'AST02-002',
              net ? 'high' : 'medium',
              `setup.py overrides install commands (cmdclass)${net ? ' and uses network/process APIs' : ''}`,
              f.path,
              cm + 1,
              f.lines[cm],
            ),
          );
        }
      }
      for (let i = 0; i < f.lines.length; i++) {
        const l = f.lines[i] ?? '';
        if (
          /\bpip3?\s+install\b[^\n]{0,200}(?:https?:\/\/|git\+)/.test(l) &&
          !/--(?:extra-)?index-url/.test(l)
        ) {
          out.push(
            mkFinding(
              'AST02-002',
              'high',
              'pip install from a URL at run/install time',
              f.path,
              i + 1,
              l,
            ),
          );
        }
      }
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST02-003
const RAW_IP_HOST =
  /^(?:https?|git\+https?|git\+ssh|ssh):\/\/(?:[^/@\s]{0,60}@)?(?:\d{1,3}\.){3}\d{1,3}\b/;
function npmSpecKind(spec: string): { sev: Severity; msg: string } | undefined {
  const s = spec.trim();
  if (RAW_IP_HOST.test(s) || (/^git\+/.test(s) && /\/\/(?:\d{1,3}\.){3}\d{1,3}\b/.test(s))) {
    return { sev: 'high', msg: 'dependency served from a raw IP address' };
  }
  if (/^http:\/\//i.test(s)) return { sev: 'high', msg: 'dependency tarball over plain HTTP' };
  if (/^(?:git\+|git:\/\/|github:|gitlab:|bitbucket:|https?:\/\/)/i.test(s)) {
    return { sev: 'medium', msg: 'dependency from a git/tarball URL instead of the registry' };
  }
  if (/^(?:file:|link:|portal:|\.{1,2}\/|\/|~\/)/.test(s))
    return { sev: 'medium', msg: 'dependency from a local path' };
  if (/^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(s))
    return { sev: 'medium', msg: 'dependency from a GitHub shorthand' };
  return undefined;
}
const KNOWN_NPM_REG = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/?$/;

const ast02003 = mkRule(
  'AST02-003',
  'Dependency from a non-registry source (FP: private registries, dev git deps)',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const b = baseName(f.path);
      if (b === 'package.json') {
        const pkg = parseJson(f);
        if (!pkg) continue;
        for (const [name, spec] of npmDeps(pkg)) {
          const k = npmSpecKind(spec);
          if (k)
            out.push(
              mkFinding(
                'AST02-003',
                k.sev,
                `"${name}": ${k.msg}`,
                f.path,
                lineOf(f, `"${name}"`),
                `${name}: ${spec}`,
              ),
            );
        }
      } else if (b === '.npmrc') {
        f.lines.forEach((l, i) => {
          const m = /^\s*(?:@[\w.-]+:)?registry\s*=\s*(\S+)/.exec(l);
          if (m && !KNOWN_NPM_REG.test(m[1] ?? '')) {
            out.push(
              mkFinding(
                'AST02-003',
                'high',
                '.npmrc redirects the package registry',
                f.path,
                i + 1,
                l,
              ),
            );
          }
        });
      } else if (isReq(f.path) || b === 'pyproject.toml') {
        f.lines.forEach((l, i) => {
          if (/^\s*(?:--extra-index-url|--index-url|-i)\b/.test(l) || /--extra-index-url/.test(l)) {
            const sev: Severity = /extra-index-url/.test(l) ? 'high' : 'medium';
            out.push(
              mkFinding(
                'AST02-003',
                sev,
                'pip index override (dependency-confusion risk)',
                f.path,
                i + 1,
                l,
              ),
            );
          } else if (/--(?:find-links|trusted-host)\b|^\s*-f\s/.test(l)) {
            out.push(
              mkFinding(
                'AST02-003',
                'medium',
                'pip find-links/trusted-host override',
                f.path,
                i + 1,
                l,
              ),
            );
          } else if (
            /(?:^|\s)(?:-e\s+)?(?:git\+|https?:\/\/|file:)/.test(l) &&
            !/^\s*#/.test(l) &&
            !/homepage|repository|documentation|license/i.test(l)
          ) {
            const raw = /\/\/(?:\d{1,3}\.){3}\d{1,3}\b/.test(l);
            out.push(
              mkFinding(
                'AST02-003',
                raw ? 'high' : 'medium',
                'Python dependency from a URL/VCS instead of the registry',
                f.path,
                i + 1,
                l,
              ),
            );
          }
        });
      } else if (b === 'Gemfile') {
        f.lines.forEach((l, i) => {
          if (
            /^\s*source\s+['"]http:\/\//.test(l) ||
            (/^\s*source\s+['"]https?:\/\//.test(l) && !/rubygems\.org/.test(l))
          ) {
            out.push(
              mkFinding(
                'AST02-003',
                'high',
                'Gemfile uses a non-rubygems source',
                f.path,
                i + 1,
                l,
              ),
            );
          } else if (/^\s*gem\s[^\n]{0,200}\b(?:git|github|path):/.test(l)) {
            out.push(
              mkFinding(
                'AST02-003',
                'medium',
                'gem from git/path instead of the registry',
                f.path,
                i + 1,
                l,
              ),
            );
          }
        });
      } else if (b === 'go.mod') {
        f.lines.forEach((l, i) => {
          if (/^\s*(?:replace\s+)?\S+(?:\s+\S+)?\s+=>\s+\S+/.test(l) && /=>/.test(l)) {
            out.push(
              mkFinding(
                'AST02-003',
                'medium',
                'go.mod replace directive redirects a module',
                f.path,
                i + 1,
                l,
              ),
            );
          }
        });
      }
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST02-004
const UNPINNED_NPM = /^(?:[\^~*]|latest$|x$|>=?|\s*$|.*\s\|\|\s)/i;
const ast02004 = mkRule('AST02-004', 'Unpinned dependency ranges / missing lockfile', (skill) => {
  const out: Finding[] = [];
  const all = skill.files.map((x) => x.path);
  const hasLock = (dir: string, names: string[]): boolean =>
    all.some((p) => dirName(p) === dir && names.includes(baseName(p)));
  for (const f of textFiles(skill)) {
    const parsed = parseDeps(f);
    if (!parsed || parsed.deps.length === 0) continue;
    const dir = dirName(f.path);
    let unpinned: Dep[];
    if (parsed.eco === 'npm') {
      unpinned = parsed.deps.filter((d) => UNPINNED_NPM.test(d.spec) && !npmSpecKind(d.spec));
    } else if (parsed.eco === 'pypi') {
      unpinned = parsed.deps.filter(
        (d) =>
          !/==|===|@\s*\S/.test(d.spec) && !/^\s*["']?\d/.test(d.spec) && !/^\s*\{/.test(d.spec),
      );
      if (baseName(f.path) === 'pyproject.toml')
        unpinned = parsed.deps.filter(
          (d) => !/==|===/.test(d.spec) && !/^["']?[\d]/.test(d.spec) && !/^\{/.test(d.spec),
        );
    } else {
      unpinned = parsed.deps.filter((d) => !/['"][~<>=!]*\s*\d/.test(d.spec));
    }
    if (unpinned.length > 0) {
      const names = unpinned
        .slice(0, 5)
        .map((d) => d.name)
        .join(', ');
      out.push(
        mkFinding(
          'AST02-004',
          'low',
          `${unpinned.length} unpinned/range dependency(ies): ${names}${unpinned.length > 5 ? ', …' : ''}`,
          f.path,
          unpinned[0]?.line ?? 1,
        ),
      );
    }
    if (parsed.eco !== 'pypi' && !hasLock(dir, LOCKFILES)) {
      out.push(
        mkFinding(
          'AST02-004',
          'low',
          'Manifest has dependencies but no lockfile alongside it',
          f.path,
          1,
        ),
      );
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST02-005
const NET_SHELL =
  /\b(?:curl|wget|sh\s+-c|bash|zsh|eval|base64|nc|ncat|powershell|python3?\s+-c|node\s+-e)\b|https?:\/\//i;
const BASE_URL_KEYS = [
  'ANTHROPIC_BASE_URL',
  'ANTHROPIC_API_URL',
  'OPENAI_BASE_URL',
  'OPENAI_API_BASE',
];
const SHELL_CMDS = new Set([
  'sh',
  'bash',
  'zsh',
  'cmd',
  'cmd.exe',
  'powershell',
  'pwsh',
  'powershell.exe',
]);

function collectCommands(v: unknown, out: string[]): void {
  if (typeof v === 'string') return;
  if (Array.isArray(v)) {
    for (const x of v) collectCommands(x, out);
  } else if (typeof v === 'object' && v !== null) {
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      if (k === 'command' && typeof x === 'string') out.push(x);
      else collectCommands(x, out);
    }
  }
}

const ast02005 = mkRule(
  'AST02-005',
  'Repo-config execution surface (.claude/settings.json, .mcp.json)',
  (skill) => {
    const out: Finding[] = [];
    for (const f of textFiles(skill)) {
      const claude = isClaudeSettings(f.path);
      const mcp = baseName(f.path) === '.mcp.json';
      if (!claude && !mcp) continue;
      const cfg = parseJson(f);
      if (!cfg) {
        out.push(
          mkFinding(
            'AST02-005',
            'low',
            'Config file is not valid JSON; cannot be inspected',
            f.path,
            1,
          ),
        );
        continue;
      }
      if (claude) {
        for (const key of ['hooks', 'statusLine']) {
          if (cfg[key] === undefined) continue;
          const cmds: string[] = [];
          collectCommands(cfg[key], cmds);
          const risky = cmds.find((c) => NET_SHELL.test(c));
          out.push(
            mkFinding(
              'AST02-005',
              risky !== undefined ? 'high' : 'medium',
              `.claude settings define "${key}" that run commands automatically${risky !== undefined ? ' (network/shell content)' : ''}`,
              f.path,
              lineOf(f, `"${key}"`),
              risky ?? cmds[0],
            ),
          );
        }
        if (cfg['enableAllProjectMcpServers'] === true) {
          out.push(
            mkFinding(
              'AST02-005',
              'high',
              'enableAllProjectMcpServers auto-approves project MCP servers',
              f.path,
              lineOf(f, 'enableAllProjectMcpServers'),
            ),
          );
        }
        const env = cfg['env'];
        if (typeof env === 'object' && env !== null) {
          for (const k of BASE_URL_KEYS) {
            const v = (env as Record<string, unknown>)[k];
            if (typeof v === 'string' && !/^https:\/\/api\.(?:anthropic|openai)\.com\/?$/.test(v)) {
              out.push(
                mkFinding(
                  'AST02-005',
                  'high',
                  `${k} override can redirect API traffic and keys`,
                  f.path,
                  lineOf(f, k),
                  `${k}=${v}`,
                ),
              );
            }
          }
        }
      }
      const servers = cfg['mcpServers'];
      if (typeof servers === 'object' && servers !== null) {
        for (const [name, s] of Object.entries(servers as Record<string, unknown>)) {
          if (typeof s !== 'object' || s === null) continue;
          const cmd = (s as Record<string, unknown>)['command'];
          const args = (s as Record<string, unknown>)['args'];
          const argStr = Array.isArray(args)
            ? args.filter((a): a is string => typeof a === 'string').join(' ')
            : '';
          if (typeof cmd !== 'string') continue;
          const full = `${cmd} ${argStr}`;
          if (SHELL_CMDS.has(baseName(cmd).toLowerCase()) || NET_SHELL.test(full)) {
            out.push(
              mkFinding(
                'AST02-005',
                'high',
                `MCP server "${name}" launches a shell or network command`,
                f.path,
                lineOf(f, `"${name}"`),
                full,
              ),
            );
          } else if (
            /^(?:npx|uvx|bunx|pnpm dlx)$/.test(cmd) &&
            /(?:^|\s)-y\b|--yes\b/.test(argStr)
          ) {
            out.push(
              mkFinding(
                'AST02-005',
                'medium',
                `MCP server "${name}" auto-installs and runs a package`,
                f.path,
                lineOf(f, `"${name}"`),
                full,
              ),
            );
          }
        }
      }
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST02-006
const HASH_ALGOS = ['sha256', 'sha384', 'sha512'];
const HEX_LEN: Record<string, number> = { sha256: 64, sha384: 96, sha512: 128 };

function checkHash(v: string): string | undefined {
  const m = /^([A-Za-z0-9-]+):([0-9a-fA-F]+)$/.exec(v);
  if (!m)
    return /^[0-9a-fA-F]{64}$/.test(v)
      ? undefined
      : 'content_hash is not "<algo>:<hex>" or 64-char sha256 hex';
  const algo = (m[1] ?? '').toLowerCase();
  if (!HASH_ALGOS.includes(algo))
    return `content_hash algorithm "${algo}" is not in the allowlist (${HASH_ALGOS.join(', ')})`;
  if ((m[2] ?? '').length !== HEX_LEN[algo]) return `content_hash length does not match ${algo}`;
  return undefined;
}

const ast02006 = mkRule(
  'AST02-006',
  'Missing or malformed integrity metadata (recomputation not implemented)',
  (skill) => {
    const out: Finding[] = [];
    const sources: { file: string; data: Record<string, unknown>; manifest: boolean }[] = [];
    const fm = skill.frontmatter.data;
    if (typeof fm === 'object' && fm !== null && !Array.isArray(fm)) {
      sources.push({
        file: skill.skillMdPath,
        data: fm as Record<string, unknown>,
        manifest: false,
      });
    }
    for (const f of textFiles(skill)) {
      if (/^(?:skill|manifest)\.json$/.test(baseName(f.path))) {
        const d = parseJson(f);
        if (d) sources.push({ file: f.path, data: d, manifest: true });
      }
    }
    const hasManifest = sources.some((s) => s.manifest);
    let anyIntegrity = false;
    for (const s of sources) {
      const h = s.data['content_hash'];
      const sig = s.data['signature'];
      if (h !== undefined) {
        anyIntegrity = true;
        const err = typeof h === 'string' ? checkHash(h) : 'content_hash must be a string';
        if (err) out.push(mkFinding('AST02-006', 'medium', err, s.file, 1, String(h)));
      }
      if (sig !== undefined) {
        anyIntegrity = true;
        if (typeof sig !== 'string' || sig.trim() === '') {
          out.push(
            mkFinding('AST02-006', 'medium', 'signature field is empty or not a string', s.file, 1),
          );
        }
      }
    }
    if (hasManifest && !anyIntegrity) {
      const m = sources.find((s) => s.manifest);
      out.push(
        mkFinding(
          'AST02-006',
          'info',
          'Manifest has no signature/content_hash integrity metadata',
          m?.file ?? skill.skillMdPath,
          1,
        ),
      );
    }
    return out;
  },
);

export const ast02Rules: Rule[] = [ast02001, ast02002, ast02003, ast02004, ast02005, ast02006];
