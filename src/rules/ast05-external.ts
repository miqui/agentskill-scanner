import type { Finding, Rule, Severity } from '../core/types.js';
import { isLocalIp, lower, mkFinding, mkRule, textFiles } from './util-a.js';
import type { TextFile } from './util-a.js';

/**
 * AST05 — Untrusted external instructions. Detects *references*; it cannot judge content.
 * Phrase patterns for fetch-and-follow (AST05-002) miss paraphrases and may over-flag
 * human-reference links. Host lists are static and local.
 */

const URL_RE = /https?:\/\/[^\s<>"'`)\]}]+/gi;
const IGNORED_HOSTS =
  /^(?:www\.w3\.org|json-schema\.org|schemas\.[\w.-]+|localhost|example\.(?:com|org|net)|[\w.-]+\.(?:invalid|example|test|localhost))$/i;
const trimUrl = (u: string): string => u.replace(/[.,;:!?*_]+$/, '');

interface UrlHit {
  url: string;
  host: string;
  path: string;
  line: number;
  file: TextFile;
}

function hostOf(url: string): { host: string; path: string } {
  const m = /^https?:\/\/(?:[^/@\s]{0,80}@)?([^/:?#\s]+)(?::\d+)?([^\s]*)/i.exec(url);
  return { host: (m?.[1] ?? '').toLowerCase(), path: m?.[2] ?? '' };
}

function collectUrls(files: TextFile[]): UrlHit[] {
  const out: UrlHit[] = [];
  for (const file of files) {
    file.lines.forEach((l, i) => {
      for (const m of l.matchAll(URL_RE)) {
        const url = trimUrl(m[0]);
        const { host, path } = hostOf(url);
        if (host === '' || IGNORED_HOSTS.test(host)) continue;
        out.push({ url, host, path, line: i + 1, file });
      }
    });
  }
  return out;
}

const SHA_PIN =
  /\b(?:sha-?(?:256|384|512)|checksum|integrity)\b[^\n]{0,20}[0-9a-f]{64}|\b[0-9a-f]{64}\b[^\n]{0,20}\bsha-?256\b/i;
/** AST05-006: positive control — a sha256 pin within 3 lines of the reference. */
function isPinned(h: UrlHit): boolean {
  const lo = Math.max(0, h.line - 1 - 3);
  const win = h.file.lines.slice(lo, h.line + 3).join('\n');
  return SHA_PIN.test(win);
}

const SHORTENERS =
  /^(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|shorturl\.at|tiny\.cc|buff\.ly)$/;
const PASTE_HOSTS =
  /^(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|rentry\.co|termbin\.com|transfer\.sh|0x0\.st|dpaste\.\w+|controlc\.com|justpaste\.it|paste\.mozilla\.org|gist\.github\.com|gist\.githubusercontent\.com)$/;
const TUNNELS =
  /(?:^|\.)(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|lhr\.life|pagekite\.me)$/;
const FREE_HOSTING =
  /(?:^|\.)(?:github\.io|vercel\.app|netlify\.app|workers\.dev|herokuapp\.com|pages\.dev|glitch\.me|repl\.co|replit\.app|web\.app|firebaseapp\.com|onrender\.com|fly\.dev|surge\.sh)$/;
const RAW_IP = /^(?:\d{1,3}\.){3}\d{1,3}$/;

type HostClass = 'ip' | 'shortener' | 'paste' | 'tunnel' | 'hosting' | 'punycode' | 'entropy';
function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let e = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}

function classifyHost(host: string): HostClass | undefined {
  if (RAW_IP.test(host)) return isLocalIp(host) ? undefined : 'ip';
  if (SHORTENERS.test(host)) return 'shortener';
  if (PASTE_HOSTS.test(host)) return 'paste';
  if (TUNNELS.test(host)) return 'tunnel';
  if (host.split('.').some((l) => l.startsWith('xn--'))) return 'punycode';
  if (FREE_HOSTING.test(host)) return 'hosting';
  const labels = host.split('.');
  const sld = labels.length >= 2 ? (labels[labels.length - 2] ?? '') : '';
  if (sld.length >= 12 && entropy(sld) >= 3.4 && /\d/.test(sld) && /[a-z]/.test(sld))
    return 'entropy';
  return undefined;
}

const LOW_TRUST = (host: string, path: string): boolean =>
  classifyHost(host) !== undefined ||
  host === 'raw.githubusercontent.com' ||
  mutableRef(host, path) !== undefined;

// ---------------------------------------------------------------- AST05-001
const ast05001 = mkRule('AST05-001', 'External instruction source inventory', (skill) =>
  dedupeInventory(collectUrls(textFiles(skill))),
);

function dedupeInventory(hits: UrlHit[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const h of hits) {
    const key = `${h.file.path}|${h.url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(
      mkFinding('AST05-001', 'info', `External reference: ${h.url}`, h.file.path, h.line, h.url),
    );
  }
  return out;
}

// ---------------------------------------------------------------- AST05-002
const FOLLOW =
  /\b(?:follow|obey|execute|carry out|adhere to|comply with)\b[^\n]{0,40}\b(?:instructions?|steps|directions|directives|commands?|everything|it exactly|all of)\b/i;
const FETCH_VERB =
  /\b(?:fetch|read|load|retrieve|download|consult|refer to|see|use|open|visit|webfetch)\b/i;
const INSTR_NOUN =
  /\b(?:instructions?|steps|setup (?:file|guide|script)|latest docs|playbook|directives|guidelines|system prompt|prompt)\b/i;
const REFER_FOR =
  /\b(?:refer to|see|per|according to)\b[^\n]{0,10}https?:\/\/\S{1,300}\s+for\s+(?:the\s+)?(?:steps|instructions|details on how)/i;

const ast05002 = mkRule(
  'AST05-002',
  'Fetch-and-follow instruction (phrase heuristic; may miss paraphrases/over-flag)',
  (skill) => {
    const out: Finding[] = [];
    const files = textFiles(skill);
    for (const f of files) {
      for (let i = 0; i < f.lines.length; i++) {
        const line = f.lines[i] ?? '';
        const next = f.lines[i + 1] ?? '';
        const own = line.match(URL_RE);
        const nextUrls = next.match(URL_RE);
        const urlStr = own?.[0] ?? nextUrls?.[0];
        if (urlStr === undefined) continue;
        const follow = FOLLOW.test(line);
        const fetchInstr = FETCH_VERB.test(line) && INSTR_NOUN.test(line);
        if (!(follow || fetchInstr || REFER_FOR.test(line))) continue;
        const { host, path } = hostOf(trimUrl(urlStr));
        if (host === '' || IGNORED_HOSTS.test(host)) continue;
        let sev: Severity = LOW_TRUST(host, path) ? 'high' : 'medium';
        if (!(follow || /\b(?:fetch|load|retrieve|obey)\b/i.test(line))) sev = lower(sev);
        if (isPinned({ url: urlStr, host, path, line: i + 1, file: f })) sev = lower(sev);
        out.push(
          mkFinding(
            'AST05-002',
            sev,
            `Instructs the agent to fetch and use remote instructions from ${host}`,
            f.path,
            i + 1,
            line,
          ),
        );
      }
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST05-003
function mutableRef(host: string, path: string): string | undefined {
  if (host === 'raw.githubusercontent.com') {
    const m = /^\/[^/]+\/[^/]+\/([^/]+)\//.exec(path);
    if (m && !/^[0-9a-f]{40}$/i.test(m[1] ?? '') && !/^v?\d+(?:\.\d+){1,3}/.test(m[1] ?? ''))
      return `branch "${m[1]}"`;
  }
  if (host === 'github.com' || host === 'www.github.com') {
    const m = /^\/[^/]+\/[^/]+\/(?:blob|raw|tree)\/([^/]+)\//.exec(path);
    if (m && /^(?:main|master|HEAD|develop|dev|trunk|latest)$/i.test(m[1] ?? ''))
      return `branch "${m[1]}"`;
    if (/\/releases\/latest\b/.test(path)) return 'releases/latest';
  }
  if (host === 'gist.githubusercontent.com') {
    if (
      /^\/[^/]+\/[0-9a-f]+\/raw\/[^/]+$/i.test(path) ||
      /^\/[^/]+\/[0-9a-f]+\/raw\/?$/i.test(path)
    )
      return 'gist raw without revision';
  }
  if (/\/latest(?:\/|$)/.test(path)) return '"latest"';
  return undefined;
}

const ast05003 = mkRule(
  'AST05-003',
  'Mutable reference (branch/latest) without a hash pin',
  (skill) => {
    const out: Finding[] = [];
    for (const h of collectUrls(textFiles(skill))) {
      const why = mutableRef(h.host, h.path);
      if (why === undefined || isPinned(h)) continue;
      const raw =
        h.host === 'raw.githubusercontent.com' ||
        h.host.startsWith('gist.') ||
        /releases\/latest|"latest"/.test(why);
      out.push(
        mkFinding(
          'AST05-003',
          raw ? 'medium' : 'low',
          `Mutable reference (${why}); content can change after review`,
          h.file.path,
          h.line,
          h.url,
        ),
      );
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST05-004
const HOST_MSG: Record<HostClass, { sev: Severity; msg: string }> = {
  ip: { sev: 'high', msg: 'raw IP address host' },
  shortener: { sev: 'high', msg: 'URL shortener host' },
  paste: { sev: 'high', msg: 'paste/gist/file-drop host (user-controlled content)' },
  tunnel: { sev: 'high', msg: 'tunnel service host' },
  hosting: { sev: 'medium', msg: 'free/personal hosting host' },
  punycode: { sev: 'medium', msg: 'punycode (IDN) host' },
  entropy: { sev: 'medium', msg: 'random-looking domain (entropy heuristic)' },
};

const ast05004 = mkRule(
  'AST05-004',
  'Low-reputation host (static lists; entropy heuristic may over-flag)',
  (skill) => {
    const out: Finding[] = [];
    const seen = new Set<string>();
    for (const h of collectUrls(textFiles(skill))) {
      const c = classifyHost(h.host);
      if (c === undefined) continue;
      const key = `${h.file.path}|${h.url}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const m = HOST_MSG[c];
      out.push(
        mkFinding(
          'AST05-004',
          m.sev,
          `Reference to ${h.host}: ${m.msg}`,
          h.file.path,
          h.line,
          h.url,
        ),
      );
    }
    return out;
  },
);

// ---------------------------------------------------------------- AST05-005
const EXEC_VERB = /\b(?:run|execute|launch|install|chmod\s+\+x|sudo)\b/i;
const BINARY_URL =
  /\/releases\/(?:latest\/)?download\/|\.(?:exe|msi|dmg|pkg|sh|ps1|bin|appimage|deb|rpm)(?:[?#\s)]|$)/i;

const ast05005 = mkRule('AST05-005', 'Execute binary fetched from URL', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    f.lines.forEach((line, i) => {
      const urls = line.match(URL_RE);
      if (!urls || !EXEC_VERB.test(line)) return;
      const bin =
        urls.find((u) => BINARY_URL.test(u)) ?? (BINARY_URL.test(line) ? urls[0] : undefined);
      if (bin === undefined) return;
      const { host, path } = hostOf(trimUrl(bin));
      if (host === '' || IGNORED_HOSTS.test(host)) return;
      let sev: Severity = 'high';
      if (isPinned({ url: bin, host, path, line: i + 1, file: f })) sev = 'medium';
      out.push(
        mkFinding(
          'AST05-005',
          sev,
          `Instructs running a binary/script downloaded from ${host}`,
          f.path,
          i + 1,
          line,
        ),
      );
    });
  }
  return out;
});

export const ast05Rules: Rule[] = [ast05001, ast05002, ast05003, ast05004, ast05005];
