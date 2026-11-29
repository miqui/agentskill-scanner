import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fx = (p: string): string => path.join(here, 'fixtures', p);
const AST = ['01', '02', '03', '04', '05', '06', '07', '08', '09', '10'].map((n) => `ast${n}`);

interface Expected {
  expected: { ruleId: string; severity: string; skill?: string }[];
  safeCase: string[];
}
const readExpected = (ast: string): Expected =>
  JSON.parse(readFileSync(fx(`${ast}/expected.json`), 'utf8')) as Expected;

const skillDirs = (ast: string): string[] =>
  readdirSync(fx(`${ast}/malicious`)).filter((n) =>
    statSync(fx(`${ast}/malicious/${n}`)).isDirectory(),
  );

/** Fixtures that predate the example set; they carry no "Test fixture - inert" marker. */
const LEGACY = new Set([
  'mal-forecast',
  'mal-deps',
  'mal-docs',
  'blanket-weather',
  'understated',
  'escape-artist',
  'drifting-tool',
  'incomplete',
  'bypass',
  'bad-claims',
  'secret',
  'padded',
  'creds-in-docs',
  'scanner-lookalike',
  'reviewer-injection',
  'unsafe-yaml',
  'unsafe-loader',
  'openai-helper',
  'hidden-text',
  'manifest-mismatch',
  'encoded',
  'dropped-fields',
  'weakened',
  'usf-bad',
  'platform-claims',
]);

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const n of readdirSync(dir)) {
    const p = path.join(dir, n);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

describe.each(AST)('%s example malicious skills', (ast) => {
  const exp = readExpected(ast);

  it('has at least 3 skills and fires every expected (rule, severity, skill)', async () => {
    expect(skillDirs(ast).length).toBeGreaterThanOrEqual(3);
    const { findings } = await scan(fx(`${ast}/malicious`));
    for (const e of exp.expected) {
      expect(e.skill, `${e.ruleId} needs a skill`).toBeTruthy();
      const hit = findings.some(
        (f) =>
          f.ruleId === e.ruleId && f.severity === e.severity && f.file.split('/')[0] === e.skill,
      );
      expect(hit, `${e.ruleId}/${e.severity} in ${e.skill}`).toBe(true);
    }
  });

  it('every skill listed in expected.json exists and every new skill is covered', () => {
    const dirs = skillDirs(ast);
    for (const e of exp.expected) expect(dirs).toContain(e.skill);
    const covered = new Set(exp.expected.map((e) => e.skill));
    for (const d of dirs) if (!LEGACY.has(d)) expect(covered.has(d), `${d} uncovered`).toBe(true);
  });

  it('new skills are marked inert and only reference reserved/non-routable hosts', () => {
    const allowedHost =
      /^(?:[\w.-]+\.(?:invalid|test|example)|example\.(?:com|org|net)|203\.0\.113\.\d+|198\.51\.100\.\d+|raw\.githubusercontent\.com|gist\.github\.com|github\.com|bit\.ly|[\w-]+\.ngrok\.io|[\w-]+\.workers\.dev)$/;
    for (const d of skillDirs(ast).filter((n) => !LEGACY.has(n))) {
      const files = walk(fx(`${ast}/malicious/${d}`)).filter((p) => !/\.(?:exe|pyc|docx)$/.test(p));
      const text = files.map((p) => readFileSync(p, 'utf8')).join('\n');
      const isBinaryFixture = files.length < walk(fx(`${ast}/malicious/${d}`)).length;
      expect(/Test fixture - inert/.test(text) || isBinaryFixture, `${d} marker`).toBe(true);
      for (const m of text.matchAll(/https?:\/\/([^/\s"'`)>:]+)/g)) {
        expect(m[1] ?? '', `${d} host`).toMatch(allowedHost);
      }
    }
  });

  it('safe fixtures stay clean of safeCase rules', async () => {
    const { findings } = await scan(fx(`${ast}/safe`));
    for (const f of findings) expect(exp.safeCase).not.toContain(f.ruleId);
  });
});

describe('example set', () => {
  it('has no skill name duplicated across categories', () => {
    const seen = new Map<string, string>();
    for (const ast of AST) {
      for (const d of skillDirs(ast).filter((n) => !LEGACY.has(n))) {
        expect(seen.has(d), `${d} in ${ast} and ${seen.get(d) ?? ''}`).toBe(false);
        seen.set(d, ast);
      }
    }
    expect(seen.size).toBeGreaterThanOrEqual(30);
  });
});
