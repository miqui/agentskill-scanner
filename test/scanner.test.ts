import { mkdir, mkdtemp, rm, symlink, writeFile, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli-main.js';
import { parseSkillMd } from '../src/core/frontmatter.js';
import { isBinary } from '../src/core/loader.js';
import { runRules, sortFindings } from '../src/core/engine.js';
import { ast04Metadata } from '../src/rules/ast04-metadata.js';
import {
  formatJson,
  formatSarif,
  formatText,
  loadSkills,
  scan,
  version,
  VERSION,
} from '../src/index.js';
import type { Finding, Rule, Skill } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fx = (p: string): string => path.join(here, 'fixtures', p);
const only = { rules: [ast04Metadata] };

let tmp: string;
beforeAll(async () => {
  tmp = await mkdtemp(path.join(tmpdir(), 'ass-'));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

const mkSkill = async (name: string, md: string): Promise<string> => {
  const d = path.join(tmp, name);
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, 'SKILL.md'), md);
  return d;
};
const VALID = '---\nname: ok\ndescription: fine\n---\nbody\n';

describe('frontmatter', () => {
  it('handles BOM, CRLF and "..." terminator', () => {
    const r = parseSkillMd('\uFEFF---\r\nname: a\r\n...\r\nbody');
    expect(r.frontmatter.data).toEqual({ name: 'a' });
    expect(r.frontmatter.bodyStartLine).toBe(4);
  });
  it('reports absent, unterminated and invalid YAML', () => {
    expect(parseSkillMd('hi').frontmatter.present).toBe(false);
    expect(parseSkillMd('---\nname: a\n').frontmatter.error).toMatch(/not terminated/);
    expect(parseSkillMd('---\na: [\n---\n').frontmatter.error).toMatch(/invalid YAML/);
    expect(parseSkillMd('---\na: 1\na: 2\n---\n').frontmatter.error).toMatch(/invalid YAML/);
  });
});

describe('loader', () => {
  it('loads a single skill with files', async () => {
    const { skills, findings } = await loadSkills(fx('safe/pdf-summarizer'));
    expect(findings).toEqual([]);
    expect(skills).toHaveLength(1);
    const files = skills[0]!.files.map((f) => f.path);
    expect(files).toEqual(['SKILL.md', 'scripts/run.py']);
    expect(skills[0]!.files.every((f) => f.isText && f.content !== undefined)).toBe(true);
  });
  it('discovers a directory of skills in sorted order', async () => {
    const { skills } = await loadSkills(fx('safe'));
    expect(skills.map((s) => s.relRoot)).toEqual(['pdf-summarizer', 'weather']);
  });
  it('reports bad targets and empty dirs', async () => {
    expect((await loadSkills(path.join(tmp, 'nope'))).findings[0]?.ruleId).toBe('SCAN-009');
    expect((await loadSkills(fx('safe/weather/SKILL.md'))).findings[0]?.message).toMatch(
      /not a directory/,
    );
    const empty = path.join(tmp, 'empty');
    await mkdir(empty);
    expect((await loadSkills(empty)).findings[0]?.ruleId).toBe('SCAN-010');
  });
  it('flags binary files and oversize files', async () => {
    const d = await mkSkill('bin', VALID);
    await writeFile(path.join(d, 'blob.bin'), Buffer.from([0, 1, 2, 3]));
    await writeFile(path.join(d, 'big.txt'), 'a'.repeat(200));
    await writeFile(path.join(d, 'bigbin.dat'), Buffer.alloc(200));
    const { skills, findings } = await loadSkills(d, { maxFileSize: 100 });
    const ids = findings.map((f) => `${f.ruleId}:${f.file}`).sort();
    expect(ids).toContain('SCAN-006:big.txt');
    expect(ids).toContain('SCAN-006:bigbin.dat');
    expect(ids).toContain('SCAN-007:blob.bin');
    const byPath = new Map(skills[0]!.files.map((f) => [f.path, f]));
    expect(byPath.get('big.txt')).toMatchObject({ isText: true, size: 200 });
    expect(byPath.get('big.txt')?.content).toBeUndefined();
    expect(byPath.get('bigbin.dat')?.isText).toBe(false);
  });
  it('detects binary via NUL and invalid UTF-8', () => {
    expect(isBinary(Buffer.from('hello'))).toBe(false);
    expect(isBinary(Buffer.from([0x68, 0x00]))).toBe(true);
    expect(isBinary(Buffer.from([0xff, 0xfe, 0xfd]))).toBe(true);
  });
  it('never follows symlinks and flags escapes', async () => {
    const d = await mkSkill('sym', VALID);
    await writeFile(path.join(d, 'inside.txt'), 'x');
    await symlink(path.join(d, 'inside.txt'), path.join(d, 'inner-link'));
    await symlink('/etc/hosts', path.join(d, 'outer-link'));
    await symlink(path.join(tmp, 'missing-target'), path.join(d, 'broken-link'));
    const { skills, findings } = await loadSkills(d);
    const sym = findings.filter((f) => f.ruleId === 'SCAN-003');
    expect(sym.map((f) => [f.file, f.severity]).sort()).toEqual([
      ['broken-link', 'high'],
      ['inner-link', 'low'],
      ['outer-link', 'high'],
    ]);
    expect(skills[0]!.files.map((f) => f.path)).not.toContain('outer-link');
  });
  it('rejects a symlinked SKILL.md', async () => {
    const d = path.join(tmp, 'symmd');
    await mkdir(d);
    await symlink(fx('safe/weather/SKILL.md'), path.join(d, 'SKILL.md'));
    const r = await loadSkills(d);
    expect(r.skills).toHaveLength(0);
    expect(r.findings[0]).toMatchObject({ ruleId: 'SCAN-003', severity: 'high' });
  });
  it('rejects oversize and binary SKILL.md', async () => {
    const big = await mkSkill('bigmd', VALID + 'a'.repeat(300));
    expect((await loadSkills(big, { maxFileSize: 100 })).findings[0]?.ruleId).toBe('SCAN-006');
    const d = path.join(tmp, 'binmd');
    await mkdir(d);
    await writeFile(path.join(d, 'SKILL.md'), Buffer.from([0, 1, 2]));
    expect((await loadSkills(d)).findings[0]?.ruleId).toBe('SCAN-007');
  });
  it('enforces file-count and depth limits', async () => {
    const d = await mkSkill('many', VALID);
    for (const n of ['a', 'b', 'c']) await writeFile(path.join(d, `${n}.txt`), n);
    const r = await loadSkills(d, { maxFiles: 2 });
    expect(r.findings.some((f) => f.ruleId === 'SCAN-005')).toBe(true);

    const deep = await mkSkill('deep', VALID);
    await mkdir(path.join(deep, 'x', 'y'), { recursive: true });
    await writeFile(path.join(deep, 'x', 'y', 'z.txt'), 'z');
    const r2 = await loadSkills(deep, { maxDepth: 1 });
    expect(r2.findings.some((f) => f.ruleId === 'SCAN-002')).toBe(true);

    const root = path.join(tmp, 'deeproot');
    await mkdir(path.join(root, 'a', 'b', 'c'), { recursive: true });
    const r3 = await loadSkills(root, { maxDepth: 1 });
    expect(r3.findings.map((f) => f.ruleId)).toContain('SCAN-002');
  });
  it.skipIf(process.getuid?.() === 0)('reports unreadable files and directories', async () => {
    const d = await mkSkill('perm', VALID);
    await writeFile(path.join(d, 'secret.txt'), 's');
    await mkdir(path.join(d, 'locked'));
    await chmod(path.join(d, 'secret.txt'), 0o000);
    await chmod(path.join(d, 'locked'), 0o000);
    const r = await loadSkills(d);
    await chmod(path.join(d, 'secret.txt'), 0o600);
    await chmod(path.join(d, 'locked'), 0o700);
    const ids = r.findings.map((f) => f.ruleId);
    expect(ids).toContain('SCAN-008');
    expect(ids).toContain('SCAN-001');
    // unreadable dir during discovery
    const root = path.join(tmp, 'permroot');
    await mkdir(path.join(root, 'locked'), { recursive: true });
    await chmod(path.join(root, 'locked'), 0o000);
    const r2 = await loadSkills(root);
    await chmod(path.join(root, 'locked'), 0o700);
    expect(r2.findings.map((f) => f.ruleId)).toContain('SCAN-001');
  });
  it('skips fifos as special files', async () => {
    const { execFileSync } = await import('node:child_process');
    const d = await mkSkill('fifo', VALID);
    execFileSync('mkfifo', [path.join(d, 'pipe')]);
    const r = await loadSkills(d);
    expect(r.findings.map((f) => f.ruleId)).toContain('SCAN-004');
  });
  it('skips .git and node_modules during discovery', async () => {
    const root = path.join(tmp, 'skipdirs');
    await mkdir(path.join(root, '.git'), { recursive: true });
    await mkdir(path.join(root, 'node_modules', 'p'), { recursive: true });
    await writeFile(path.join(root, 'node_modules', 'p', 'SKILL.md'), VALID);
    await mkdir(path.join(root, 'real'));
    await writeFile(path.join(root, 'real', 'SKILL.md'), VALID);
    await mkdir(path.join(root, 'real', '.git'));
    await writeFile(path.join(root, 'real', '.git', 'HEAD'), 'x');
    const r = await loadSkills(root);
    expect(r.skills.map((s) => s.relRoot)).toEqual(['real']);
    expect(r.skills[0]!.files.map((f) => f.path)).toEqual(['real/SKILL.md']);
  });
});

describe('AST04-005 rule', () => {
  it('is clean for safe fixtures', async () => {
    expect((await scan(fx('safe'))).findings).toEqual([]);
  });
  it('flags the malicious fixtures', async () => {
    const r = await scan(fx('malicious'), only);
    const got = r.findings.map((f) => `${f.file}|${f.severity}|${f.message.slice(0, 20)}`);
    expect(got).toEqual([
      'bad-name/SKILL.md|high|frontmatter "descrip',
      'bad-name/SKILL.md|medium|"name" must be lower',
      'bad-yaml/SKILL.md|high|invalid YAML: Flow s',
      'no-frontmatter/SKILL.md|high|SKILL.md has no YAML',
      'unterminated/SKILL.md|high|frontmatter is not t',
    ]);
    expect(r.findings.every((f) => f.astId === 'AST04' && f.ruleId === 'AST04-005')).toBe(true);
  });
  it('covers each metadata shape', async () => {
    const cases: [string, string | RegExp][] = [
      ['---\n- a\n---\n', /mapping/],
      ['---\n---\n', /mapping|missing required field "name"/],
      ['---\ndescription: d\n---\n', /missing required field "name"/],
      ['---\nname: 5\ndescription: d\n---\n', /"name" must be a string/],
      ['---\nname: ok\n---\n', /missing required field "description"/],
      ['---\nname: ok\ndescription: [a]\n---\n', /"description" must be a string/],
      [`---\nname: ok\ndescription: ${'x'.repeat(1100)}\n---\n`, /exceeds 1024/],
    ];
    let i = 0;
    for (const [md, re] of cases) {
      const d = await mkSkill(`case${i++}`, md);
      const r = await scan(d);
      expect(r.findings.some((f) => re instanceof RegExp && re.test(f.message))).toBe(true);
    }
  });
});

describe('engine', () => {
  const skill = { skillMdPath: 'a/SKILL.md' } as unknown as Skill;
  it('isolates rule errors', () => {
    const bad: Rule = {
      id: 'X-1',
      astId: 'AST01',
      title: 't',
      check: () => {
        throw new Error('boom');
      },
    };
    const nonError: Rule = {
      id: 'X-2',
      astId: 'AST01',
      title: 't',
      check: () => {
        throw 'str';
      },
    };
    const ok: Rule = { id: 'X-3', astId: 'AST01', title: 't', check: () => [] };
    const f = runRules([skill], [bad, nonError, ok]);
    expect(f.map((x) => x.message)).toEqual(['rule X-1 failed: boom', 'rule X-2 failed: str']);
    expect(f[0]?.ruleId).toBe('SCAN-011');
  });
  it('orders deterministically', () => {
    const mk = (
      file: string,
      line: number,
      ruleId: string,
      severity: Finding['severity'],
    ): Finding => ({
      ruleId,
      astId: 'AST01',
      severity,
      message: 'm',
      file,
      line,
    });
    const input = [
      mk('b', 1, 'R1', 'low'),
      mk('a', 2, 'R1', 'low'),
      mk('a', 1, 'R2', 'low'),
      mk('a', 1, 'R1', 'low'),
      mk('a', 1, 'R1', 'high'),
      { ...mk('a', 1, 'R1', 'high'), message: 'a' },
    ];
    const out = sortFindings(input);
    expect(out.map((f) => `${f.file}${f.line}${f.ruleId}${f.severity}${f.message}`)).toEqual([
      'a1R1higha',
      'a1R1highm',
      'a1R1lowm',
      'a1R2lowm',
      'a2R1lowm',
      'b1R1lowm',
    ]);
    expect(sortFindings([...input].reverse())).toEqual(out);
  });
});

describe('reporters', () => {
  it('text', async () => {
    const r = await scan(fx('malicious/no-frontmatter'));
    expect(formatText(r)).toBe(
      'SKILL.md:1  HIGH  AST04-005  SKILL.md has no YAML frontmatter\n1 finding in 1 skill\n',
    );
    const clean = formatText(await scan(fx('safe/weather')));
    expect(clean).toBe('0 findings in 1 skill\n');
    const withEv = formatText(await scan(fx('malicious/bad-name'), only));
    expect(withEv).toContain('    evidence: Google Workspace!!');
    expect(withEv).toContain('2 findings in 1 skill');
  });
  it('json', async () => {
    const r = await scan(fx('malicious/bad-name'), only);
    const parsed = JSON.parse(formatJson(r)) as typeof r;
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.skills).toEqual([{ name: 'bad-name', path: '.' }]);
  });
  it('sarif 2.1.0', async () => {
    const r = await scan(fx('malicious'), only);
    r.findings.push({
      ruleId: 'SCAN-003',
      astId: 'AST08',
      severity: 'low',
      message: 'm',
      file: 'x',
      line: 0,
    });
    r.findings.push({ ...r.findings[0]!, ruleId: 'UNKNOWN-1', severity: 'critical' });
    const doc = JSON.parse(formatSarif(r)) as {
      version: string;
      runs: {
        tool: { driver: { name: string; rules: { id: string }[] } };
        results: {
          ruleId: string;
          ruleIndex: number;
          level: string;
          locations: { physicalLocation: { region: { startLine: number } } }[];
        }[];
      }[];
    };
    expect(doc.version).toBe('2.1.0');
    const run = doc.runs[0]!;
    expect(run.tool.driver.name).toBe('agentskill-scanner');
    expect(run.results).toHaveLength(7);
    for (const res of run.results) {
      expect(run.tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
      expect(res.locations[0]?.physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
    }
    expect(new Set(run.results.map((x) => x.level))).toEqual(new Set(['error', 'warning', 'note']));
  });
});

describe('cli', () => {
  const run = async (args: string[]): Promise<{ code: number; out: string; err: string }> => {
    let out = '';
    let err = '';
    const code = await runCli(args, { out: (s) => (out += s), err: (s) => (err += s) });
    return { code, out, err };
  };
  it('--version / --help', async () => {
    expect(await run(['--version'])).toMatchObject({ code: 0, out: `${VERSION}\n` });
    expect(version()).toBe(VERSION);
    const h = await run(['--help']);
    expect(h.code).toBe(0);
    expect(h.out).toContain('Usage: agentskill-scanner');
    expect(h.out).toContain('Examples:');
    expect(h.out).toContain('agentskill-scanner ~/.claude/skills');
    expect(h.out).toContain('searched recursively');
  });
  it('exit 0 on clean, 1 on findings, honors --fail-on', async () => {
    expect((await run([fx('safe')])).code).toBe(0);
    expect((await run([fx('malicious')])).code).toBe(1);
    expect((await run([fx('malicious'), '--fail-on', 'critical'])).code).toBe(0);
    expect((await run([fx('malicious'), '--fail-on', 'none'])).code).toBe(0);
    expect((await run([fx('malicious/bad-name'), '--fail-on', 'medium'])).code).toBe(1);
    expect((await run([fx('malicious/bad-name'), '--fail-on', 'high'])).code).toBe(1);
  });
  it('formats', async () => {
    const j = await run([fx('safe'), '--format', 'json']);
    expect(JSON.parse(j.out)).toMatchObject({ findings: [] });
    const s = await run([fx('malicious'), '--format=sarif']);
    expect(JSON.parse(s.out)).toMatchObject({ version: '2.1.0' });
    expect((await run([fx('safe'), '--format', 'text'])).out).toContain('0 findings');
  });
  it('exit 2 on usage errors', async () => {
    expect((await run([])).code).toBe(2);
    expect((await run(['a', 'b'])).code).toBe(2);
    expect((await run(['--bogus', 'x'])).code).toBe(2);
    expect((await run([fx('safe'), '--format', 'xml'])).code).toBe(2);
    expect((await run([fx('safe'), '--fail-on', 'bad'])).code).toBe(2);
  });
  it('nonexistent path is a finding (exit 1)', async () => {
    expect((await run([path.join(tmp, 'nope')])).code).toBe(1);
  });
});
