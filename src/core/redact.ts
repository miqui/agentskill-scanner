/** Redact secrets from evidence snippets so scan results never copy credentials. */

const MASK = '***';

const RULES: Array<[RegExp, string]> = [
  // PEM private key material
  [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
    '[REDACTED PRIVATE KEY]',
  ],
  // URI userinfo: scheme://user:password@host
  [/(\b[a-z][a-z0-9+.-]{0,15}:\/\/[^\s:@/]{0,100}):[^\s@/]{1,200}@/gi, `$1:${MASK}@`],
  // key=value / key: value for secret-looking names
  [
    /((?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)s?["']?\s*[:=]\s*["']?)[^\s"'&,;]{3,}/gi,
    `$1${MASK}`,
  ],
  // Authorization headers
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, `$1 ${MASK}`],
  // well-known token shapes
  [/\b(?:gh[pousr]_|github_pat_|sk-|sk_live_|xox[abprs]-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{8,}/g, MASK],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, MASK],
];

export function redactSecrets(s: string): string {
  let out = s;
  for (const [re, rep] of RULES) out = out.replace(re, rep);
  return out;
}
