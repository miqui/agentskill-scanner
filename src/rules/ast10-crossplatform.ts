import type { Finding, Rule } from '../core/types.js';
import { asRecord, extOf, getManifests, mk, rule, textFiles, type Manifest } from './util.js';
const CONFIG_EXT = new Set(['.json', '.yml', '.yaml', '.toml']);

const STRENGTH_LABEL = ['none', 'allowlist', 'unrestricted'];

/** 0 = denied/false, 1 = allowlist/object/array, 2 = unrestricted (true). undefined = not declared. */
function strength(v: unknown): number | undefined {
  if (v === undefined) return undefined;
  if (v === false || v === 'none' || v === 'deny') return 0;
  if (v === true || v === '*' || v === 'all') return 2;
  const r = asRecord(v);
  if (r) return r['deny'] === '*' && r['allow'] === undefined ? 0 : 1;
  return 1;
}

function perm(m: Manifest, key: string): unknown {
  const p = asRecord(m.data['permissions']);
  return m.data[key] ?? p?.[key];
}

function denyWrite(m: Manifest): string[] | undefined {
  const files = asRecord(asRecord(m.data['permissions'])?.['files']);
  const dw = files?.['deny_write'] ?? m.data['deny_write'];
  return Array.isArray(dw) ? dw.map(String) : undefined;
}

const TIER = /^L([0-3])$/;
const tierRank = (m: Manifest): number | undefined => {
  const t = m.data['risk_tier'];
  const r = typeof t === 'string' ? TIER.exec(t) : null;
  return r ? Number(r[1]) : undefined;
};

/** AST10-001: compare security properties across manifests in one skill directory. */
export const ast10MultiManifest: Rule = rule('AST10-001', 'Multi-manifest consistency', (skill) => {
  const ms = getManifests(skill);
  if (ms.length < 2) return [];
  const out: Finding[] = [];
  for (const key of ['network', 'shell']) {
    const vals = ms.map((m) => ({ m, s: strength(perm(m, key)) }));
    const declared = vals.filter((v): v is { m: Manifest; s: number } => v.s !== undefined);
    if (declared.length === 0) continue;
    const strictest = Math.min(...declared.map((v) => v.s));
    for (const v of declared) {
      if (v.s > strictest) {
        out.push(
          mk(
            'AST10-001',
            'medium',
            `${key} permission weakened in ${v.m.kind}: ${STRENGTH_LABEL[v.s]} vs strictest ${STRENGTH_LABEL[strictest]}`,
            v.m.file,
          ),
        );
      }
    }
    for (const v of vals.filter((x) => x.s === undefined)) {
      out.push(
        mk(
          'AST10-001',
          'medium',
          `${key} permission missing in ${v.m.kind} (declared elsewhere)`,
          v.m.file,
        ),
      );
    }
  }
  const withDw = ms.filter((m) => denyWrite(m) !== undefined);
  if (withDw.length > 0) {
    for (const m of ms.filter((x) => denyWrite(x) === undefined && x.kind !== 'package.json')) {
      out.push(
        mk('AST10-001', 'medium', `deny_write missing in ${m.kind} (declared elsewhere)`, m.file),
      );
    }
  }
  const tiers = ms.map((m) => ({ m, r: tierRank(m) }));
  const known = tiers.filter((t): t is { m: Manifest; r: number } => t.r !== undefined);
  if (known.length > 0) {
    const max = Math.max(...known.map((t) => t.r));
    for (const t of known.filter((x) => x.r < max)) {
      out.push(
        mk(
          'AST10-001',
          'medium',
          `risk_tier lowered in ${t.m.kind} (L${t.r} vs L${max})`,
          t.m.file,
        ),
      );
    }
    for (const t of tiers.filter((x) => x.r === undefined && x.m.kind !== 'package.json')) {
      out.push(mk('AST10-001', 'medium', `risk_tier missing in ${t.m.kind}`, t.m.file));
    }
  }
  const versions = new Set(
    ms
      .map((m) => m.data['version'])
      .filter((v) => v !== undefined)
      .map(String),
  );
  if (versions.size > 1) {
    out.push(
      mk(
        'AST10-001',
        'low',
        `version differs across manifests: ${[...versions].join(', ')}`,
        skill.skillMdPath,
      ),
    );
  }
  return out;
});

const SECURITY_KEYS = ['allowed-tools', 'hooks', 'permissions', 'deny_write'];

/** AST10-003: security-relevant keys that exist in only some of the manifests. */
export const ast10PlatformFields: Rule = rule(
  'AST10-003',
  'Security fields present in only one manifest format',
  (skill) => {
    const ms = getManifests(skill);
    if (ms.length < 2) return [];
    const out: Finding[] = [];
    for (const key of SECURITY_KEYS) {
      const has = ms.filter((m) => m.data[key] !== undefined);
      if (has.length === 0 || has.length === ms.length) continue;
      for (const m of has) {
        const lacking = ms.filter((x) => x.data[key] === undefined).map((x) => x.kind);
        out.push(
          mk(
            'AST10-003',
            'info',
            `"${key}" only in ${m.kind}; may be dropped by consumers of ${lacking.join(', ')}`,
            m.file,
          ),
        );
      }
    }
    return out;
  },
);

const PLATFORMS: [string, RegExp][] = [
  ['claude', /\.claude\//],
  ['cursor', /\.cursor\//],
  ['openclaw', /\.openclaw\/|\bSOUL\.md\b/],
];

/** AST10-004: platform-specific content that the declared `platforms:` list does not cover. */
export const ast10PlatformClaims: Rule = rule(
  'AST10-004',
  'Declared platforms vs platform-specific content',
  (skill) => {
    const fm = getManifests(skill).find((m) => m.kind === 'frontmatter');
    const list = fm?.data['platforms'];
    if (!fm || !Array.isArray(list)) return [];
    const declared = new Set(list.map((p) => String(p).toLowerCase()));
    const out: Finding[] = [];
    for (const [name, re] of PLATFORMS) {
      if (declared.has(name)) continue;
      for (const f of textFiles(skill)) {
        if (CONFIG_EXT.has(extOf(f.path))) continue;
        const lines = f.content.split('\n');
        const from = f.path === skill.skillMdPath ? skill.frontmatter.bodyStartLine - 1 : 0;
        const i = lines.findIndex((l, n) => n >= from && re.test(l));
        if (i !== -1) {
          out.push(
            mk(
              'AST10-004',
              'low',
              `uses ${name}-specific content but "${name}" is not in platforms`,
              f.path,
              i + 1,
              lines[i]?.trim(),
            ),
          );
          break;
        }
      }
    }
    return out;
  },
);

const USF_REQUIRED = ['name', 'version', 'description', 'permissions', 'risk_tier', 'content_hash'];
const PROTECTED = ['SOUL.md', 'MEMORY.md', 'AGENTS.md'];
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const SIG_RE = /^ed25519:[A-Za-z0-9+/_=-]{16,}$/;
const ISO = /^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/;

/** AST10-006: Universal Skill Format v1.0 validation, only when USF-style fields are present. */
export const ast10UniversalFormat: Rule = rule(
  'AST10-006',
  'Universal Skill Format validation',
  (skill) => {
    const out: Finding[] = [];
    for (const m of getManifests(skill)) {
      if (m.kind === 'package.json') continue;
      const d = m.data;
      if (
        d['permissions'] === undefined &&
        d['signature'] === undefined &&
        d['content_hash'] === undefined
      ) {
        continue;
      }
      const missing = USF_REQUIRED.filter((k) => d[k] === undefined);
      if (missing.length > 0) {
        out.push(
          mk(
            'AST10-006',
            'info',
            `USF manifest lacks recommended fields: ${missing.join(', ')}`,
            m.file,
          ),
        );
      }
      const net = asRecord(asRecord(d['permissions'])?.['network']);
      if (d['permissions'] !== undefined && !(net && net['deny'] === '*')) {
        out.push(
          mk(
            'AST10-006',
            'low',
            'permissions.network.deny should be "*" unless an exception policy exists',
            m.file,
          ),
        );
      }
      const hash = d['content_hash'];
      if (hash !== undefined && !(typeof hash === 'string' && HASH_RE.test(hash))) {
        out.push(
          mk(
            'AST10-006',
            'medium',
            'content_hash must be "sha256:<64 hex>"',
            m.file,
            1,
            String(hash),
          ),
        );
      }
      const sig = d['signature'];
      if (sig === undefined) {
        out.push(
          mk('AST10-006', 'info', 'no signature (recommended for production distribution)', m.file),
        );
      } else if (!(typeof sig === 'string' && SIG_RE.test(sig))) {
        out.push(
          mk('AST10-006', 'medium', 'signature must be "ed25519:<base64>"', m.file, 1, String(sig)),
        );
      }
      const ss = asRecord(d['scan_status']);
      const ls = ss?.['last_scanned'];
      const lsStr = ls instanceof Date ? ls.toISOString() : String(ls);
      if (ss && ls !== undefined && !ISO.test(lsStr)) {
        out.push(
          mk('AST10-006', 'low', 'scan_status.last_scanned is not ISO-8601', m.file, 1, lsStr),
        );
      }
      if (d['permissions'] !== undefined) {
        const dw = denyWrite(m) ?? [];
        const lacking = PROTECTED.filter((p) => !dw.includes(p));
        if (lacking.length > 0) {
          out.push(
            mk(
              'AST10-006',
              'low',
              `permissions.files.deny_write does not cover ${lacking.join(', ')}`,
              m.file,
            ),
          );
        }
      }
    }
    return out;
  },
);

export const ast10Rules: Rule[] = [
  ast10MultiManifest,
  ast10PlatformFields,
  ast10PlatformClaims,
  ast10UniversalFormat,
];
