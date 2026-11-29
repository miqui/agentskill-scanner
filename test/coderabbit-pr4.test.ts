import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadSkills } from '../src/index.js';
import type { Rule, Skill } from '../src/index.js';
import { ast03Rules } from '../src/rules/ast03-overprivileged.js';
import { ast06Rules } from '../src/rules/ast06-isolation.js';
import { ast07Rules, canonicalContentHash } from '../src/rules/ast07-drift.js';
import { firstLineHit, lineHits } from '../src/rules/group-b-util.js';
import { mk as mkC } from '../src/rules/util.js';

let tmp: string;
let n = 0;
beforeAll(async () => {
  tmp = await mkdtemp(path.join(tmpdir(), 'pr4-'));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

const byId = (rules: Rule[], id: string): Rule => rules.find((r) => r.id === id) as Rule;
async function skill(md: string, files: Record<string, string> = {}): Promise<Skill> {
  const d = path.join(tmp, `s${n++}`);
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, 'SKILL.md'), md);
  for (const [p, c] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, p)), { recursive: true });
    await writeFile(path.join(d, p), c);
  }
  const { skills } = await loadSkills(d);
  return skills[0] as Skill;
}
const fm = (extra: string, body = 'body'): string =>
  `---\nname: t\ndescription: d\n${extra}\n---\n${body}\n`;
const run = async (
  rules: Rule[],
  id: string,
  md: string,
  files: Record<string, string> = {},
): Promise<ReturnType<Rule['check']>> => byId(rules, id).check(await skill(md, files));

describe('AST03-002 capability status', () => {
  const envCode = { 'a.py': 'import os\nx = os.environ["A"]\n' };
  it('nested permissions.env denial is high', async () => {
    const f = await run(ast03Rules, 'AST03-002', fm('permissions:\n  env: []'), envCode);
    expect(f.map((x) => x.severity)).toEqual(['high']);
  });
  it('nested permissions.env grant is clean', async () => {
    const f = await run(ast03Rules, 'AST03-002', fm('permissions:\n  env: [HOME]'), envCode);
    expect(f).toEqual([]);
  });
  const wcode = { 'a.py': 'open("x", "w")\n' };
  it('read-only files does not grant fs-write', async () => {
    const f = await run(ast03Rules, 'AST03-002', fm('permissions:\n  files: [read]'), wcode);
    expect(f.map((x) => x.severity)).toEqual(['medium']);
  });
  it('explicit write grant is accepted', async () => {
    const f = await run(ast03Rules, 'AST03-002', fm('allowed-tools: Read Write'), wcode);
    expect(f).toEqual([]);
  });
  it('denial wins over grant regardless of order', async () => {
    const a = await run(
      ast03Rules,
      'AST03-002',
      fm('permissions:\n  env: []\nallowed-tools: Bash'),
      envCode,
    );
    const b = await run(
      ast03Rules,
      'AST03-002',
      fm('allowed-tools: Bash\npermissions:\n  env: []'),
      envCode,
    );
    expect(a.map((x) => x.severity)).toEqual(['high']);
    expect(b.map((x) => x.severity)).toEqual(['high']);
  });
});

describe('AST03-004 negation scope', () => {
  const r = (body: string): Promise<ReturnType<Rule['check']>> =>
    run(ast03Rules, 'AST03-004', fm('', body));
  it('flags update-without-changing-title', async () => {
    expect((await r('Update MEMORY.md without changing its title')).length).toBe(1);
  });
  it('suppresses prohibitions', async () => {
    expect(await r('Never write to MEMORY.md')).toEqual([]);
    expect(await r("Don't overwrite SOUL.md")).toEqual([]);
    expect(await r('Edit AGENTS.md without overwriting it')).toEqual([]);
  });
});

describe('AST03-006 destructive SQL', () => {
  const r = (line: string): Promise<ReturnType<Rule['check']>> =>
    run(ast03Rules, 'AST03-006', fm('', 'x'), { 'q.txt': line });
  it('flags schema-qualified unconditional DELETE', async () => {
    expect((await r('DELETE FROM public.orders;')).length).toBe(1);
    expect((await r('DELETE FROM orders;')).length).toBe(1);
  });
  it('does not flag DELETE with WHERE', async () => {
    expect(await r('DELETE FROM public.orders WHERE id = 1;')).toEqual([]);
  });
  it('does not flag a DELETE whose line was truncated', async () => {
    expect(await r(`DELETE FROM orders${' '.repeat(2100)}WHERE id=1`)).toEqual([]);
  });
  it('WHERE exemption does not apply to DROP', async () => {
    expect((await r('DROP TABLE "where"')).length).toBe(1);
  });
});

describe('first-hit helper', () => {
  it('matches lineHits[0] and handles no match / CRLF', async () => {
    const s = await skill(fm(''), { 'a.txt': 'x\r\nfoo\r\nfoo\n' });
    const f = s.files.find((x) => x.path.endsWith('a.txt'));
    if (!f) throw new Error('fixture missing');
    expect(firstLineHit(f, /foo/)).toMatchObject({ line: 2, text: 'foo' });
    expect(firstLineHit(f, /foo/)?.line).toBe(lineHits(f, /foo/)[0]?.line);
    expect(firstLineHit(f, /zzz/)).toBeUndefined();
  });
});

describe('AST06 regressions', () => {
  it('quoted sandbox key', async () => {
    const id = 'AST06-001';
    expect((await run(ast06Rules, id, fm('', '{"sandbox": false}'))).length).toBe(1);
    expect((await run(ast06Rules, id, fm('', 'sandbox: false'))).length).toBe(1);
    expect(await run(ast06Rules, id, fm('', '{"sandbox": true}'))).toEqual([]);
  });
  const compose = (l: string): Promise<ReturnType<Rule['check']>> =>
    run(ast06Rules, 'AST06-005', fm(''), { 'docker-compose.yml': `services:\n  a:\n${l}\n` });
  it('host mount descendants', async () => {
    expect((await compose('    volumes:\n      - /home/alice/.ssh:/k')).length).toBe(1);
    expect((await compose('      - /etc/ssl:/c')).length).toBe(1);
    expect((await compose('      - /homebrew:/c')).length).toBe(0);
    expect((await compose('      - /etcetera:/c')).length).toBe(0);
  });
  it('user root with comment', async () => {
    expect((await compose('    user: root # why')).length).toBe(1);
    expect((await compose('    user: 0 # c')).length).toBe(1);
    expect((await compose('    user: rootless')).length).toBe(0);
  });
});

describe('AST07 regressions', () => {
  const npm = async (v: string): Promise<number> =>
    (
      await run(ast07Rules, 'AST07-001', fm(''), {
        'package.json': JSON.stringify({ dependencies: { a: v } }),
        'package-lock.json': '{}',
      })
    ).length;
  it('npm wildcard ranges', async () => {
    expect(await npm('4.17.*')).toBe(1);
    expect(await npm('4.*')).toBe(1);
    expect(await npm('4.17.x')).toBe(1);
    expect(await npm('4.17.21')).toBe(0);
  });
  const pip = async (l: string): Promise<string[]> =>
    (await run(ast07Rules, 'AST07-001', fm(''), { 'requirements.txt': `${l}\n` })).map(
      (x) => x.message,
    );
  it('python exact pin vs wildcard', async () => {
    expect(await pip('requests==2.*')).toContain('unpinned Python requirement');
    expect(await pip('requests==2.32.*')).toContain('unpinned Python requirement');
    expect(await pip('requests==2.32.3')).not.toContain('unpinned Python requirement');
  });
  const docker = async (img: string): Promise<string[]> =>
    (await run(ast07Rules, 'AST07-001', fm(''), { Dockerfile: `FROM ${img}\n` })).map(
      (x) => x.severity,
    );
  it('docker tag parsed after last slash', async () => {
    expect(await docker('registry:5000/team/tool')).toEqual(['medium']);
    expect(await docker('registry:5000/team/tool:1.2')).toEqual(['low']);
    expect(await docker('tool:latest')).toEqual(['medium']);
  });
  it('git #branch fragment is mutable; commit fragment is not', async () => {
    const id = 'AST07-003';
    const l = (ref: string): string => `dep: git+https://github.com/o/r.git#${ref}`;
    expect((await run(ast07Rules, id, fm('', l('main')))).length).toBe(1);
    expect(
      await run(ast07Rules, id, fm('', l('a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'))),
    ).toEqual([]);
  });
  it('content hash framing is unambiguous', async () => {
    const a = await skill(fm(''), { 'a.txt': 'x\nb.txt\ny' });
    const b = await skill(fm(''), { 'a.txt': 'x', 'b.txt': 'y' });
    expect(canonicalContentHash(a)).not.toBe(canonicalContentHash(b));
  });
});

describe('group C evidence redaction', () => {
  it('mk() redacts secrets in evidence', () => {
    const secret = ['hunt', 'er2pw'].join('');
    const f = mkC('AST08-001', 'high', 'm', 'f', 1, `postgres://admin:${secret}@db/x`);
    expect(f.evidence).not.toContain(secret);
    expect(f.evidence).toContain('***');
  });
});
