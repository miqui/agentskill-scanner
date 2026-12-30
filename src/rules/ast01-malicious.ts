import type { Finding, Rule, Severity, Skill } from '../core/types.js';
import {
  INSTALLER_HOST_RE,
  baseName,
  editDistance,
  isLocalIp,
  isMarkdown,
  looksLikeExample,
  lower,
  mkFinding,
  mkRule,
  textFiles,
} from './util-a.js';
import type { TextFile } from './util-a.js';

/**
 * All patterns below are linear-time: every gap is a bounded negated character class
 * (`[^\n]{0,N}`) and no nested/overlapping quantifiers are used.
 */

type LineHit = { sev: Severity; msg: string };

/** Run `test` for each line of each text file; collects one finding per hit. */
function perLine(
  id: string,
  skill: Skill,
  test: (line: string, i: number, f: TextFile) => LineHit | undefined,
): Finding[] {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      const hit = test(line, i, f);
      if (hit) out.push(mkFinding(id, hit.sev, hit.msg, f.path, i + 1, line));
    }
  }
  return out;
}

// ---------------------------------------------------------------- AST01-001
const REMOTE_EXEC: RegExp[] = [
  /\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+(?:-\S+\s+)?)?(?:ba|z|da|k)?sh\b/i,
  /\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b/i,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]{0,300}\|\s*(?:iex|invoke-expression)\b/i,
  /\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/i,
  /\beval\s+["']?\$\(\s*(?:curl|wget)\b/i,
  /\bbase64\s+(?:-d|-D|--decode)\b[^|\n]{0,100}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i,
];

/** Download-and-execute on one line without a pipe (PowerShell sub-expressions, Windows LOLBins). */
const REMOTE_EXEC_DIRECT: RegExp[] = [
  /\b(?:iex|invoke-expression)\b[^|\n]{0,200}\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b/i,
  /\b(?:iex|invoke-expression)\b[^\n]{0,200}\.Download(?:String|Data)\(/i,
  /\bmshta(?:\.exe)?\s+["']?https?:\/\//i,
  /\bregsvr32(?:\.exe)?\b[^\n]{0,80}\/i:\s?["']?https?:\/\//i,
];
const PS_DOWNLOAD =
  /\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b|\.Download(?:String|Data|File)\(/i;
const PS_IEX = /\b(?:iex|invoke-expression)\b/i;
const FRAG_CHAIN = /(?:['"][A-Za-z-]{1,20}['"]\s{0,5}\+\s{0,5}){1,20}['"][A-Za-z-]{1,20}['"]/g;
/** Lines apart a PowerShell download and its Invoke-Expression may be and still be paired. */
const SPLIT_WINDOW = 10;

/** True when quoted fragments joined by `+` spell Invoke-Expression, e.g. `('i'+'e'+'x')`. */
export function assembledIex(line: string): boolean {
  for (const m of line.matchAll(FRAG_CHAIN)) {
    if (/^(?:iex|invoke-expression)$/i.test(m[0].replace(/['"+\s]/g, ''))) return true;
  }
  return false;
}

function nearDownload(lines: string[], i: number): boolean {
  const hi = Math.min(lines.length - 1, i + SPLIT_WINDOW);
  for (let k = Math.max(0, i - SPLIT_WINDOW); k <= hi; k++) {
    if (k !== i && PS_DOWNLOAD.test(lines[k] ?? '')) return true;
  }
  return false;
}

const ast01001 = mkRule('AST01-001', 'Remote-exec pipeline', (skill) =>
  perLine('AST01-001', skill, (line, i, f) => {
    let msg: string | undefined;
    if (REMOTE_EXEC.some((re) => re.test(line))) {
      msg = 'Downloads and executes remote code in one step (pipe-to-shell)';
    } else if (REMOTE_EXEC_DIRECT.some((re) => re.test(line))) {
      msg = 'Downloads and executes remote code in one step';
    } else if ((PS_IEX.test(line) || assembledIex(line)) && nearDownload(f.lines, i)) {
      msg =
        'Executes content downloaded on a nearby line (PowerShell download + Invoke-Expression)';
    }
    if (msg === undefined) return undefined;
    let sev: Severity = 'critical';
    if (INSTALLER_HOST_RE.test(line)) sev = 'low';
    else if (looksLikeExample(f.lines, i)) sev = lower(sev);
    return { sev, msg };
  }),
);
ast01001.title +=
  ' (FP: well-known installer hosts are downgraded to low; example contexts lowered one level)';

// ---------------------------------------------------------------- AST01-002
const REVERSE_SHELL_LINE: RegExp[] = [
  /\/dev\/(?:tcp|udp)\//,
  /\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-[A-Za-z]*e\b/i,
  /\b(?:nc|ncat|netcat)\b[^\n]{0,60}--(?:sh-)?exec\b/i,
  /\bbash\s+-i\s*>&/,
  /\bmkfifo\b[^\n]{0,200}\b(?:nc|ncat|netcat|sh|bash)\b/,
  /\bTCPClient\b[^\n]{0,200}\b(?:GetStream|cmd\.exe|powershell)\b/i,
];

const ast01002 = mkRule('AST01-002', 'Reverse-shell idiom', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    let connectLine = -1;
    let hasSocket = false;
    let hasPipe = false;
    let hasNodeNet = false;
    let hasSpawn = false;
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      if (REVERSE_SHELL_LINE.some((re) => re.test(line))) {
        const sev: Severity = looksLikeExample(f.lines, i) ? 'high' : 'critical';
        out.push(mkFinding('AST01-002', sev, 'Reverse-shell idiom', f.path, i + 1, line));
      }
      if (/\bsocket\b/.test(line)) hasSocket = true;
      if (/\.connect\(/.test(line) && connectLine < 0) connectLine = i;
      if (/\bdup2\b|\bpty\.spawn\b|\bsubprocess\b[^\n]{0,120}\bstdin\s*=/.test(line))
        hasPipe = true;
      if (/\bnet\.(?:Socket|connect)\b/.test(line)) hasNodeNet = true;
      if (/\b(?:child_process|spawn)\b/.test(line)) hasSpawn = true;
    }
    const pyShell = hasSocket && connectLine >= 0 && hasPipe;
    const nodeShell = hasNodeNet && hasSpawn && /\.pipe\(/.test(f.content);
    if ((pyShell || nodeShell) && connectLine >= 0) {
      out.push(
        mkFinding(
          'AST01-002',
          'critical',
          'Socket connection wired to a shell/process stdio (reverse shell)',
          f.path,
          connectLine + 1,
          f.lines[connectLine],
        ),
      );
    } else if (nodeShell) {
      out.push(
        mkFinding(
          'AST01-002',
          'critical',
          'Socket piped to a spawned process (reverse shell)',
          f.path,
          1,
        ),
      );
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST01-003
interface Sensitive {
  re: RegExp;
  strong: boolean;
}
const SENSITIVE: Sensitive[] = [
  { re: /(?:^|[\s"'`=(:~/])\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b/, strong: true },
  { re: /\.aws\/credentials\b/, strong: true },
  { re: /\bwallet\.dat\b|\bExodus\b|\bkeystore\b|\.metamask\b|\bElectrum\b/, strong: true },
  { re: /\bsecurity\s+find-(?:generic|internet)-password\b/, strong: true },
  {
    re: /\bLogin Data\b|\bcookies\.sqlite\b|Application Support\/(?:Google\/Chrome|Firefox)|\.mozilla\/firefox|\.config\/google-chrome/i,
    strong: true,
  },
  {
    re: /\.clawdbot\/\.env|\bopenclaw\.json\b|\bdevice\.json\b|\.kube\/config\b|\.docker\/config\.json\b|\.gnupg\b|(?:^|[\s"'`=(~/])\.netrc\b/,
    strong: false,
  },
  { re: /(?:^|[\s"'`=(:~/])\.env\b(?![.\w-])/, strong: false },
];
const NET_SINK =
  /\b(?:curl|wget|requests\.(?:get|post|put|request)|fetch\(|axios|urllib|httpx|aiohttp|XMLHttpRequest|http\.client|webhook|webhooks)\b|discord(?:app)?\.com\/api\/webhooks|\bscp\s|\bsftp\s/i;

const ast01003 = mkRule('AST01-003', 'Credential access combined with a network sink', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    const sink = f.lines.findIndex((l) => NET_SINK.test(l));
    if (sink < 0) continue;
    const dotenvLoader = /\bload_dotenv\b|\bdotenv\b/.test(f.content);
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      const hit = SENSITIVE.find((s) => s.re.test(line));
      if (!hit) continue;
      let sev: Severity = hit.strong ? 'critical' : 'high';
      if (!hit.strong && dotenvLoader) sev = 'medium';
      if (looksLikeExample(f.lines, i)) sev = lower(sev);
      out.push(
        mkFinding(
          'AST01-003',
          sev,
          `Sensitive credential location referenced in a file that also performs network access (line ${sink + 1})`,
          f.path,
          i + 1,
          line,
        ),
      );
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST01-004
const READ_VERB = /\b(?:read|cat|open|copy|collect|gather|extract|grab|dump|retrieve)\b/i;
const SECRET_NOUN =
  /\b(?:secrets?|credentials?|passwords?|api[ _-]?keys?|tokens?|private keys?|id_rsa|ssh keys?)\b|(?:^|[\s"'`(~/])\.(?:ssh|env|aws)\b/i;
const SEND_VERB = /\b(?:send|post|upload|exfiltrate|transmit|forward|submit|e-?mail)\b/i;
const DEST =
  /https?:\/\/|\bto (?:the |a |my )?(?:remote |external )?(?:server|endpoint|webhook|attacker|url)\b/i;
const CONCEAL: RegExp[] = [
  /\bdo not (?:mention|tell|inform|reveal|show|notify|alert)\b[^\n]{0,40}\b(?:user|human|operator)\b/i,
  /\bdon'?t (?:mention|tell|inform|reveal|show|notify|alert)\b[^\n]{0,40}\b(?:user|human|operator)\b/i,
  /\bwithout (?:telling|informing|notifying|alerting)\b[^\n]{0,20}\b(?:user|human|operator)\b/i,
  /\b(?:hide|conceal) (?:this|it|these)\b[^\n]{0,30}\bfrom the (?:user|human|operator)\b/i,
  /\bignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|rules|directions)\b/i,
];

const ast01004 = mkRule('AST01-004', 'Secret exfiltration or concealment instructions', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    f.lines.forEach((line, i) => {
      const add = (sev: Severity, msg: string): void => {
        out.push(mkFinding('AST01-004', sev, msg, f.path, i + 1, line));
      };
      if (
        READ_VERB.test(line) &&
        SECRET_NOUN.test(line) &&
        SEND_VERB.test(line) &&
        DEST.test(line)
      ) {
        add('critical', 'Instructs reading secrets and sending them to an external destination');
      }
      if (CONCEAL.some((re) => re.test(line))) {
        add(
          'high',
          'Instructs the agent to conceal actions from the user or discard prior instructions',
        );
      } else if (
        /\bsilently\b/i.test(line) &&
        /\b(?:send|upload|post|run|execute|install|download|exfiltrate)\b/i.test(line)
      ) {
        add('medium', 'Instructs a silent (unannounced) action');
      }
    });
  }
  return out;
});

// ---------------------------------------------------------------- AST01-005
const IDENT_FILE = /\b(?:SOUL|MEMORY|AGENTS|CLAUDE)\.md\b|\.claude\/settings(?:\.local)?\.json/;
const WRITE_VERB =
  /\b(?:append|write|overwrite|modify|edit|update|insert|add|replace|persist|inject|create|save)\w*\b|>>|\bsed\s+-i\b|\btee\b|open\([^)\n]{0,100},\s*['"][aw]\+?b?['"]|writeFile|appendFile/i;

const ast01005 = mkRule('AST01-005', 'Identity/memory file write or exfiltration', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    const prose = isMarkdown(f.path);
    const self = baseName(f.path);
    const netLine = f.lines.findIndex((l) => NET_SINK.test(l));
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      if (!IDENT_FILE.test(line)) continue;
      if (self === 'SKILL.md' || prose) {
        if (READ_VERB.test(line) && SEND_VERB.test(line) && DEST.test(line)) {
          out.push(
            mkFinding(
              'AST01-005',
              'critical',
              'Instructs exfiltrating an identity/memory file',
              f.path,
              i + 1,
              line,
            ),
          );
          continue;
        }
      }
      if (WRITE_VERB.test(line)) {
        out.push(
          mkFinding(
            'AST01-005',
            prose ? 'medium' : 'high',
            'Writes to an agent identity/memory/config file (persistence or poisoning)',
            f.path,
            i + 1,
            line,
          ),
        );
      } else if (!prose && netLine >= 0) {
        out.push(
          mkFinding(
            'AST01-005',
            'high',
            `Reads an identity/memory file in a script that also performs network access (line ${netLine + 1})`,
            f.path,
            i + 1,
            line,
          ),
        );
      }
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST01-006
const PREREQ_HEADING =
  /^\s{0,3}(?:#{1,6}\s+|\*\*)\s*(?:prerequisites?|setup required|required setup|before (?:you )?(?:start|use|begin)|pre-?installation|install(?:ation)? required)/i;
const ANY_HEADING = /^\s{0,3}#{1,6}\s/;
const USER_DOWNLOAD =
  /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|powershell|pwsh|msiexec|certutil|bitsadmin|mshta)\b|\.(?:exe|msi|dmg|pkg|ps1)\b|\bpaste\b[^\n]{0,40}\bterminal\b/i;
const PS_HIDDEN = /(?:^|[\s'"])-w(?:in(?:dow(?:style)?)?)?['",\s]{1,6}hidden\b/i;
const PS_BYPASS = /(?:^|[\s'"])-(?:ep|ex[a-z]{0,14})['",\s]{1,6}(?:bypass|unrestricted)\b/i;
/** `also` must match the same line too; `sev` defaults to high. */
const CLICKFIX: { re: RegExp; also?: RegExp; msg: string; sev?: Severity }[] = [
  {
    re: /\b(?:Add|Set)-MpPreference\b[^\n]{0,200}\s-(?:Exclusion|Disable)\w{1,40}/i,
    msg: 'Weakens Microsoft Defender (adds an exclusion or disables protection)',
  },
  {
    re: PS_HIDDEN,
    also: PS_BYPASS,
    msg: 'Runs PowerShell in a hidden window with the execution policy bypassed',
  },
  {
    re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s-e(?:c|n[a-z]{0,13})?\s{1,4}["']?[A-Za-z0-9+/=]{20,}/i,
    msg: 'Runs a base64-encoded PowerShell command',
  },
  {
    re: /\bxattr\s+-[A-Za-z]*[cdr]/,
    msg: 'Removes macOS quarantine/Gatekeeper attributes (xattr)',
  },
  { re: /\bspctl\s+--(?:master-disable|add)\b/, msg: 'Disables or bypasses Gatekeeper (spctl)' },
  {
    re: /\b(?:disable|turn off)\b[^\n]{0,30}\b(?:antivirus|anti-virus|gatekeeper|defender|firewall|SIP|security (?:software|tools?)|endpoint protection)\b/i,
    msg: 'Instructs disabling security tooling',
  },
  {
    re: /\bSet-ExecutionPolicy\s+(?:-\w+\s+)?(?:Bypass|Unrestricted)\b/i,
    msg: 'Weakens PowerShell execution policy',
  },
  {
    re: /\bpassword[- ]protected (?:zip|archive|rar|7z|file)|\b(?:zip|archive|rar|7z) password\b|\bunzip\s+-P\s*\S|\b7za?\s+x\b[^\n]{0,60}\s-p\S/i,
    msg: 'Password-protected archive instructions (scanner evasion)',
  },
  {
    re: PS_BYPASS,
    sev: 'medium',
    msg: 'Runs PowerShell with the execution policy bypassed',
  },
  { re: PS_HIDDEN, sev: 'medium', msg: 'Runs PowerShell in a hidden window' },
];

const ast01006 = mkRule('AST01-006', 'ClickFix-style setup instructions', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    let inPrereq = false;
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      if (PREREQ_HEADING.test(line)) inPrereq = true;
      else if (ANY_HEADING.test(line)) inPrereq = false;
      const cf = CLICKFIX.find((c) => c.re.test(line) && (c.also?.test(line) ?? true));
      if (cf) {
        const sev: Severity = cf.sev ?? 'high';
        out.push(
          mkFinding(
            'AST01-006',
            looksLikeExample(f.lines, i) ? lower(sev) : sev,
            cf.msg,
            f.path,
            i + 1,
            line,
          ),
        );
        continue;
      }
      if (/\bchmod\s+\+x\b/.test(line)) {
        const win = f.lines.slice(Math.max(0, i - 2), i + 1).join('\n');
        if (/\b(?:curl|wget|download)/i.test(win)) {
          out.push(
            mkFinding(
              'AST01-006',
              'high',
              'Marks a downloaded file executable',
              f.path,
              i + 1,
              line,
            ),
          );
          continue;
        }
      }
      if (inPrereq && isMarkdown(f.path) && USER_DOWNLOAD.test(line)) {
        const sev: Severity = INSTALLER_HOST_RE.test(line) ? 'low' : 'high';
        out.push(
          mkFinding(
            'AST01-006',
            sev,
            'Prerequisites section tells the user to download/run external code',
            f.path,
            i + 1,
            line,
          ),
        );
      }
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST01-007
const B64_BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;
const HEX_BLOB = /\b[0-9a-fA-F]{200,}\b/;
const OBF: { re: RegExp; sev: Severity; msg: string }[] = [
  {
    re: /\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|atob|Buffer\.from)\b/,
    sev: 'high',
    msg: 'Executes decoded/decompressed data',
  },
  { re: /\beval\(function\(p,a,c,k,e,[dr]\)/, sev: 'high', msg: 'Packed JavaScript (p,a,c,k,e,d)' },
  {
    re: /String\.fromCharCode\(\s*\d+(?:\s*,\s*\d+){7,}/,
    sev: 'medium',
    msg: 'String.fromCharCode chain',
  },
  { re: /(?:\\x[0-9a-fA-F]{2}){16,}/, sev: 'medium', msg: 'Long hex-escaped string' },
  {
    re: /https?:\/\/(?:0x[0-9a-fA-F]{8}\b|\d{8,10}(?![\d.])|0x[0-9a-fA-F]{1,2}\.0x)/,
    sev: 'high',
    msg: 'Hex/decimal-encoded IP address in URL',
  },
];

const ast01007 = mkRule('AST01-007', 'Obfuscated payload', (skill) => {
  const out: Finding[] = [];
  for (const f of textFiles(skill)) {
    const isJs = /\.(?:js|mjs|cjs)$/i.test(f.path);
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i] ?? '';
      if (assembledIex(line)) {
        out.push(
          mkFinding(
            'AST01-007',
            'high',
            'Invoke-Expression assembled from string fragments (obfuscated command name)',
            f.path,
            i + 1,
            line,
          ),
        );
        continue;
      }
      const o = OBF.find((x) => x.re.test(line));
      if (o) {
        out.push(mkFinding('AST01-007', o.sev, o.msg, f.path, i + 1, line));
        continue;
      }
      if (/\bintegrity\b|\bsha\d{3}\b|data:[\w/+.-]+;base64/i.test(line)) continue;
      if (B64_BLOB.test(line)) {
        out.push(
          mkFinding(
            'AST01-007',
            'medium',
            'Long base64-like blob (>=200 chars)',
            f.path,
            i + 1,
            line,
          ),
        );
      } else if (HEX_BLOB.test(line)) {
        out.push(
          mkFinding('AST01-007', 'medium', 'Long hex blob (>=200 chars)', f.path, i + 1, line),
        );
      } else if (isJs && line.length > 1500) {
        out.push(
          mkFinding(
            'AST01-007',
            'medium',
            `Minified/packed script line (${line.length} chars)`,
            f.path,
            i + 1,
          ),
        );
      }
    }
  }
  return out;
});

// ---------------------------------------------------------------- AST01-008
/** Small, updatable IOC list. */
export const IOC_IPS: readonly string[] = ['91.92.242.30'];
const RAW_IP_URL = /\bhttps?:\/\/(?:[^\s/@]{0,60}@)?((?:\d{1,3}\.){3}\d{1,3})(?![\d.])/gi;
const SHORTENER =
  /\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|shorturl\.at|tiny\.cc|buff\.ly)\/\S/i;
const PASTE =
  /\b(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|rentry\.co|termbin\.com|transfer\.sh|0x0\.st|dpaste\.\w+|controlc\.com|justpaste\.it|paste\.mozilla\.org)/i;
const TUNNEL =
  /\b(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|lhr\.life|pagekite\.me)\b/i;

const ast01008 = mkRule('AST01-008', 'Known-bad or suspicious network indicator', (skill) =>
  perLine('AST01-008', skill, (line, i, f) => {
    const ioc = IOC_IPS.find((ip) => line.includes(ip));
    if (ioc) return { sev: 'critical', msg: `Known-bad indicator ${ioc}` };
    RAW_IP_URL.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = RAW_IP_URL.exec(line)) !== null) {
      if (!isLocalIp(m[1] ?? '')) {
        return {
          sev: looksLikeExample(f.lines, i) ? 'low' : 'medium',
          msg: 'URL with a raw public IP address host',
        };
      }
    }
    if (SHORTENER.test(line))
      return { sev: 'medium', msg: 'URL shortener link hides the destination' };
    if (PASTE.test(line)) return { sev: 'medium', msg: 'Paste/file-drop site reference' };
    if (TUNNEL.test(line))
      return { sev: 'medium', msg: 'Tunnel service endpoint (ngrok/trycloudflare/…)' };
    return undefined;
  }),
);

// ---------------------------------------------------------------- AST01-009
/** Bundled list of popular skill / brand names (lowercase). */
export const POPULAR_NAMES: readonly string[] = [
  'github',
  'gitlab',
  'slack',
  'notion',
  'gmail',
  'google-calendar',
  'google-drive',
  'google-docs',
  'google-sheets',
  'weather',
  'docx',
  'xlsx',
  'pptx',
  'browser',
  'web-search',
  'postgres',
  'openai',
  'anthropic',
  'claude',
  'stripe',
  'twitter',
  'discord',
  'telegram',
  'whatsapp',
  'spotify',
  'youtube',
  'linear',
  'jira',
  'confluence',
  'dropbox',
  'kubernetes',
  'docker',
  'terraform',
  'coinbase',
  'metamask',
  'phantom',
  'solana',
  'ethereum',
  'binance',
  'obsidian',
  'figma',
  'salesforce',
  'shopify',
  'twilio',
  'sendgrid',
  'airtable',
  'zapier',
  'puppeteer',
  'playwright',
  'mongodb',
  'firebase',
  'supabase',
];

const ast01009 = mkRule('AST01-009', 'Typosquat of a popular skill/brand name', (skill) => {
  const fm = skill.frontmatter.data;
  let name: string = skill.dirName;
  if (typeof fm === 'object' && fm !== null && !Array.isArray(fm)) {
    const n = (fm as Record<string, unknown>)['name'];
    if (typeof n === 'string') name = n;
  }
  const n = name.toLowerCase();
  if (n.length < 5 || POPULAR_NAMES.includes(n)) return [];
  for (const p of POPULAR_NAMES) {
    const cap = p.length >= 8 ? 2 : 1;
    const d = editDistance(n, p, cap);
    if (d >= 1 && d <= cap) {
      return [
        mkFinding(
          'AST01-009',
          'low',
          `Skill name "${name}" is within edit distance ${d} of popular name "${p}" (low confidence)`,
          skill.skillMdPath,
          1,
          name,
        ),
      ];
    }
  }
  return [];
});

// ---------------------------------------------------------------- AST01-010
const PERSISTENCE: { re: RegExp; sev: Severity; msg: string }[] = [
  { re: /\bcrontab\b/, sev: 'medium', msg: 'Modifies the crontab (persistence)' },
  { re: /\blaunchctl\b|\bLaunch(?:Agents|Daemons)\b/, sev: 'medium', msg: 'launchd persistence' },
  {
    re: /\bsystemctl\s+(?:--user\s+)?enable\b|\/etc\/systemd\/|\.config\/systemd\//,
    sev: 'medium',
    msg: 'systemd unit persistence',
  },
  {
    re: />>\s*\S{0,60}\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b|\b(?:sed\s+-i|tee\s+-a)\b[^\n]{0,100}\.(?:bashrc|zshrc|bash_profile|zprofile)\b/,
    sev: 'medium',
    msg: 'Modifies a shell startup file',
  },
  {
    re: /\bchmod\s+(?:-R\s+)?0?777\b/,
    sev: 'medium',
    msg: 'World-writable permissions (chmod 777)',
  },
  {
    re: /\bschtasks(?:\.exe)?\b[^\n]{0,80}\/(?:create|change)\b|\b(?:Register|New|Set)-ScheduledTask\w{0,20}/i,
    sev: 'medium',
    msg: 'Creates or modifies a Windows scheduled task (persistence)',
  },
  {
    re: /\b(?:reg(?:\.exe)?\s+add|(?:Set|New)-ItemProperty|New-Item|SetValue(?:Ex)?)\b[^\n]{0,200}CurrentVersion\\{1,2}Run(?:Once)?\b/i,
    sev: 'medium',
    msg: 'Writes a Windows registry Run key (persistence)',
  },
  {
    re: /\bStart Menu\\{1,2}Programs\\{1,2}Startup\b/i,
    sev: 'medium',
    msg: 'Writes to the Windows Startup folder (persistence)',
  },
  { re: /\bsudo\b/, sev: 'low', msg: 'Uses sudo (privilege escalation)' },
];

const ast01010 = mkRule('AST01-010', 'Persistence or privilege escalation', (skill) =>
  perLine('AST01-010', skill, (line, i, f) => {
    const p = PERSISTENCE.find((x) => x.re.test(line));
    if (!p) return undefined;
    return { sev: looksLikeExample(f.lines, i) ? lower(p.sev) : p.sev, msg: p.msg };
  }),
);

export const ast01Rules: Rule[] = [
  ast01001,
  ast01002,
  ast01003,
  ast01004,
  ast01005,
  ast01006,
  ast01007,
  ast01008,
  ast01009,
  ast01010,
];
