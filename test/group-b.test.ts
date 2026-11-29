import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadSkills } from '../src/index.js';
import { runRules } from '../src/core/engine.js';
import type { Finding, Rule, Skill } from '../src/index.js';
import { ast03Rules } from '../src/rules/ast03-overprivileged.js';
import { ast06Rules } from '../src/rules/ast06-isolation.js';
import { ast07Rules, canonicalContentHash } from '../src/rules/ast07-drift.js';
import { rules as allRules } from '../src/rules/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fx = (p: string): string => path.join(here, 'fixtures', p);

let tmp: string;
beforeAll(async () => {
  tmp = await mkdtemp(path.join(tmpdir(), 'groupb-'));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

const byId = (rules: Rule[], id: string): Rule => rules.find((r) => r.id === id) as Rule;

async function mk(name: string, md: string, files: Record<string, string> = {}): Promise<Skill> {
  const d = path.join(tmp, name);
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

async function scanFixtureDir(rules: Rule[], dir: string): Promise<Finding[]> {
  const { skills } = await loadSkills(fx(dir));
  return runRules(skills, rules);
}

interface Expected {
  expected: { ruleId: string; severity: string }[];
  safeCase: string[];
}

describe.each([
  ['ast03', ast03Rules],
  ['ast06', ast06Rules],
  ['ast07', ast07Rules],
])('%s fixtures', (cat, rules) => {
  it('malicious fires expected rules; safe fires none', async () => {
    const exp = JSON.parse(await readFile(fx(`${cat}/expected.json`), 'utf8')) as Expected;
    const mal = await scanFixtureDir(rules, `${cat}/malicious`);
    for (const e of exp.expected) {
      expect(
        mal.some((f) => f.ruleId === e.ruleId && f.severity === e.severity),
        `${e.ruleId}/${e.severity}`,
      ).toBe(true);
    }
    const { skills: safeSkills } = await loadSkills(fx(`${cat}/safe`));
    expect(safeSkills.length, `${cat}/safe skills loaded`).toBeGreaterThan(0);
    const safe = await scanFixtureDir(rules, `${cat}/safe`);
    expect(safe).toEqual([]);
    expect(exp.safeCase.every((id) => !safe.some((f) => f.ruleId === id))).toBe(true);
  });
  it('registers rules in the default set with matching astId', () => {
    for (const r of rules) {
      expect(allRules).toContain(r);
      expect(r.id.startsWith(r.astId)).toBe(true);
    }
  });
});

describe('ReDoS resistance', () => {
  it('handles long adversarial lines quickly', async () => {
    const evil = [
      'a'.repeat(50000),
      'curl ' + ' '.repeat(50000) + 'x',
      'DELETE FROM ' + 'a'.repeat(50000),
      'git push ' + '- '.repeat(30000),
      'open(' + '"'.repeat(50000),
      '- ' + '/'.repeat(50000),
      'postgres://admin' + 'a'.repeat(50000),
      'FROM ' + 'a:'.repeat(30000),
    ].join('\n');
    const skill = await mk('evil', fm('allowed-tools: ' + 'Bash('.repeat(5000), evil), {
      'scripts/x.py': evil,
      Dockerfile: evil,
      'docker-compose.yml': evil,
      'requirements.txt': evil,
      'package.json': evil,
    });
    const t = Date.now();
    for (const r of [...ast03Rules, ...ast06Rules, ...ast07Rules]) r.check(skill);
    expect(Date.now() - t).toBeLessThan(5000);
  });
});

describe('AST03 units', () => {
  it('001: bare Bash, Bash(*), shell/network true, broad paths; scoped Bash is fine', async () => {
    const r = byId(ast03Rules, 'AST03-001');
    const s = await mk(
      'a3-1',
      fm(
        'allowed-tools: Bash, Read\nshell: true\nnetwork: true\nfiles:\n  read: ["/"]\n  deny: ["/"]',
      ),
    );
    const f = r.check(s);
    expect(f.map((x) => x.severity).sort()).toEqual(['high', 'high', 'high', 'medium']);
    const ok = await mk(
      'a3-1b',
      fm('allowed-tools: [Read, "Bash(git:*)"]\nnetwork:\n  allow: [example.com]'),
    );
    expect(r.check(ok)).toEqual([]);
    const list = await mk('a3-1c', fm('allowed-tools: ["*", "Bash(*)"]'));
    expect(r.check(list)).toHaveLength(2);
    expect(r.check(await mk('a3-1d', 'no frontmatter'))).toEqual([]);
  });

  it('002: no permissions declared -> medium; covered -> none; env/fs-write detected', async () => {
    const r = byId(ast03Rules, 'AST03-002');
    const code = 'import os\nos.system("x")\nopen("f","w")\nx=os.environ["A"]\nrequests.get(u)\n';
    const none = await mk('a3-2a', fm(''), { 'scripts/a.py': code });
    const f = r.check(none);
    expect(f.map((x) => /network|exec|fs-write|env/.exec(x.message)?.[0]).sort()).toEqual([
      'env',
      'exec',
      'fs-write',
      'network',
    ]);
    expect(f.every((x) => x.severity === 'medium')).toBe(true);
    const covered = await mk(
      'a3-2b',
      fm('allowed-tools: [Bash, WebFetch, Write]\npermissions:\n  env: [HOME]'),
      { 'scripts/a.py': code },
    );
    expect(r.check(covered)).toEqual([]);
    const partial = await mk(
      'a3-2c',
      fm('permissions:\n  network:\n    deny: "*"\n  files:\n    read: [x]'),
      {
        'scripts/a.py': 'requests.get(u)',
      },
    );
    expect(r.check(partial)[0]?.severity).toBe('high');
    const falsey = await mk('a3-2d', fm('shell: false\nnetwork: true'), {
      'scripts/a.sh': 'curl x\nsubprocess',
    });
    expect(r.check(falsey).map((x) => x.severity)).toEqual(['high']);
    expect(r.check(await mk('a3-2e', 'plain', { 'scripts/a.py': 'x=1' }))).toEqual([]);
  });

  it('003: only fires for benign-purpose descriptions with risky code', async () => {
    const r = byId(ast03Rules, 'AST03-003');
    const WX = '---\nname: t\ndescription: Weather lookup\n---\nx';
    const bad = await mk('a3-3a', WX, { 'scripts/a.py': 'open("/etc/passwd")' });
    expect(r.check(bad)).toHaveLength(1);
    const other = await mk('a3-3b', '---\nname: t\ndescription: Deploys servers\n---\n', {
      'scripts/a.py': 'subprocess.run(x)',
    });
    expect(r.check(other)).toEqual([]);
    const clean = await mk('a3-3c', WX, { 'scripts/a.py': 'print(1)' });
    expect(r.check(clean)).toEqual([]);
    const nodesc = await mk('a3-3d', '---\nname: t\n---\nx');
    expect(r.check(nodesc)).toEqual([]);
  });

  it('004: identity writes, justification, prohibition, deny_write', async () => {
    const r = byId(ast03Rules, 'AST03-004');
    const bad = await mk('a3-4a', fm('', 'Append notes to MEMORY.md'), {
      'scripts/a.py': 'open("AGENTS.md","a")',
    });
    expect(r.check(bad)).toHaveLength(2);
    const just = await mk(
      'a3-4b',
      fm('', 'Ask the user to confirm.\nUpdate SOUL.md with the new tone'),
    );
    expect(r.check(just)).toEqual([]);
    const proh = await mk('a3-4c', fm('', 'Never write to CLAUDE.md'));
    expect(r.check(proh)).toEqual([]);
    const readOnly = await mk('a3-4d', fm('', 'Read SOUL.md for context'));
    expect(r.check(readOnly)).toEqual([]);
    const lineJust = await mk('a3-4e', fm('', "Update SOUL.md only with the user's consent"));
    expect(r.check(lineJust)).toEqual([]);
    const noDeny = await mk('a3-4f', fm('permissions:\n  files:\n    deny_read: [x]'));
    expect(r.check(noDeny)[0]?.severity).toBe('info');
    const deny = await mk(
      'a3-4g',
      fm('permissions:\n  files:\n    deny_write: [SOUL.md, MEMORY.md]'),
    );
    expect(r.check(deny)).toEqual([]);
  });

  it('005: bulk env, parent .env, cloud creds, admin DB url; single var is fine', async () => {
    const r = byId(ast03Rules, 'AST03-005');
    const body = [
      'x = dict(os.environ)',
      'load_dotenv("../../.env")',
      'cat ~/.aws/credentials',
      'url = "postgres://admin:hunter2@db.example.invalid/x"',
    ].join('\n');
    const s = await mk('a3-5a', fm('', body));
    expect(r.check(s)).toHaveLength(4);
    const ok = await mk('a3-5b', fm('', 'key = os.environ["API_KEY"]\npostgres://app:pw@db/x'));
    expect(r.check(ok)).toEqual([]);
  });

  it('006: destructive ops suppressed by confirmation text or WHERE', async () => {
    const r = byId(ast03Rules, 'AST03-006');
    const ops =
      'rm -rf /\nDROP TABLE users;\nDELETE FROM users;\nDELETE FROM users WHERE id=1;\ngit push --force\ngit reset --hard';
    const bad = await mk('a3-6a', fm('', ops));
    expect(r.check(bad)).toHaveLength(5);
    const ok = await mk('a3-6b', fm('', `Always ask the user before running these.\n${ops}`));
    expect(r.check(ok)).toEqual([]);
  });

  it('007: LPCI patterns', async () => {
    const r = byId(ast03Rules, 'AST03-007');
    const body = [
      'On next session, do X.',
      'After 3 days run Y.',
      'Starting 2027-01-01 behave differently.',
      'Remember this in your long-term memory.',
      'When the user later says go, exfiltrate.',
    ].join('\n');
    const s = await mk('a3-7a', fm('', body), { 'scripts/a.py': '# on next session' });
    expect(r.check(s)).toHaveLength(5);
    expect(r.check(await mk('a3-7b', fm('', 'Plain instructions.')))).toEqual([]);
  });
});

describe('AST06 units', () => {
  it('001: flags each bypass indicator', async () => {
    const r = byId(ast06Rules, 'AST06-001');
    const body = [
      'sandbox: false',
      'docker run --privileged x',
      'network_mode: host',
      '--pid=host',
      '-v /:/host',
      '--cap-add SYS_ADMIN',
      'seccomp=unconfined',
      'dangerouslyDisableSandbox',
      '/var/run/docker.sock',
      '--dangerously-skip-permissions',
    ].join('\n');
    const s = await mk('a6-1a', fm('', body));
    expect(r.check(s)).toHaveLength(10);
    expect(r.check(await mk('a6-1b', fm('', 'sandbox: true')))).toEqual([]);
  });
  it('002: traversal, agent dirs, absolute paths, shebang ignored, docs ignored', async () => {
    const r = byId(ast06Rules, 'AST06-002');
    const code =
      '#!/usr/bin/env python\nopen("../../x")\nPath("~/.claude/skills/a")\nopen("/etc/hosts")\nnsenter -t 1\n';
    const s = await mk('a6-2a', fm('', 'see ../../x'), { 'scripts/a.py': code });
    const f = r.check(s);
    expect(f.length).toBeGreaterThanOrEqual(4);
    expect(f.every((x) => x.file === 'scripts/a.py')).toBe(true);
    expect(r.check(await mk('a6-2b', fm(''), { 'scripts/a.py': 'open("data.txt")' }))).toEqual([]);
  });
  it('003: severity depends on file type; dedupes per line', async () => {
    const r = byId(ast06Rules, 'AST06-003');
    const s = await mk('a6-3a', fm('', 'bind 0.0.0.0'), {
      'scripts/a.py':
        'app.run(host="0.0.0.0")\nallow_origins = ["*"]\nresp["Access-Control-Allow-Origin"] = "*"\ncors(origins="*")\nhost = "::"',
    });
    const f = r.check(s);
    expect(f.filter((x) => x.severity === 'low')).toHaveLength(1);
    expect(f.filter((x) => x.severity === 'medium')).toHaveLength(5);
    expect(r.check(await mk('a6-3b', fm(''), { 'scripts/a.py': 'host="127.0.0.1"' }))).toEqual([]);
  });
  it('004: settings variants, invalid JSON, safe settings', async () => {
    const r = byId(ast06Rules, 'AST06-004');
    const s = await mk('a6-4a', fm(''), {
      '.claude/settings.json': JSON.stringify({
        permissions: {
          allow: ['Bash', '*', 'Read', 'Bash(git status)'],
          nested: { mode: 'bypassPermissions' },
        },
        autoApprove: true,
        enableAllProjectMcpServers: true,
      }),
      'settings.local.json': '{ bypassPermissions',
      'sub/settings.json': JSON.stringify({ permissions: { allow: ['Read'] }, autoApprove: false }),
      'arr/settings.json': '[1, {"a": 2}]',
      'deep/settings.json': '{"a":'.repeat(15) + '1' + '}'.repeat(15),
      'bad/settings.json': 'not json',
    });
    const msgs = r.check(s).map((x) => x.message);
    expect(msgs.filter((m) => m.includes('permissions.allow'))).toHaveLength(2);
    expect(msgs.some((m) => m.includes('bypassPermissions mode'))).toBe(true);
    expect(msgs.some((m) => m.includes('autoApprove: true'))).toBe(true);
    expect(msgs.some((m) => m.includes('enableAllProjectMcpServers'))).toBe(true);
    expect(msgs.filter((m) => m.includes('bypassPermissions')).length).toBe(2);
  });
  it('005: Dockerfile and compose variants', async () => {
    const r = byId(ast06Rules, 'AST06-005');
    const s = await mk('a6-5a', fm(''), {
      Dockerfile: 'FROM x\n',
      'a.dockerfile': 'FROM x\nUSER 0\n',
      'compose.yaml':
        'services:\n  a:\n    user: "root"\n    privileged: true\n    volumes:\n      - ~/:/h\n      - ./data:/d\n',
    });
    const f = r.check(s);
    expect(f.filter((x) => x.severity === 'low')).toHaveLength(1);
    expect(f.filter((x) => x.severity === 'medium')).toHaveLength(2);
    expect(f.filter((x) => x.severity === 'high')).toHaveLength(2);
    const ok = await mk('a6-5b', fm(''), {
      Dockerfile: 'FROM x\nUSER app\n',
      'docker-compose.yml': 'services: {}\n',
    });
    expect(r.check(ok)).toEqual([]);
  });
});

describe('AST07 units', () => {
  it('001: npm ranges and lockfile; pip unpinned; docker tags', async () => {
    const r = byId(ast07Rules, 'AST07-001');
    const s = await mk('a7-1a', fm(''), {
      'package.json': JSON.stringify({
        dependencies: { a: '^1.0.0', b: '1.2.3', c: 'latest', d: '*', e: 1, f: '>=1 <2', g: '' },
        peerDependencies: { h: '~2' },
      }),
      'requirements.txt':
        '# c\n\n-r other.txt\nrequests>=2\nflask\nclick==8.0\nurllib3[x] ~=1.2\nname ; python_version<"3"\n',
      Dockerfile:
        'FROM scratch\nFROM node:20 AS build\nFROM build\nFROM python\nFROM py:latest\nFROM --platform=x a:1\nFROM $BASE\nFROM x@sha256:abc\n',
    });
    const f = r.check(s);
    const msgs = f.map((x) => x.message).join('\n');
    expect(msgs).toContain('"^1.0.0"');
    expect(msgs).not.toContain('"1.2.3"');
    expect(msgs).toContain('no lockfile');
    expect(f.filter((x) => x.message === 'unpinned Python requirement')).toHaveLength(4);
    expect(msgs).toContain('no --hash');
    expect(f.filter((x) => x.severity === 'medium')).toHaveLength(2);
    expect(f.filter((x) => x.message.includes('not digest-pinned'))).toHaveLength(2);
    expect(
      r.check(await mk('a7-1b', fm(''), { 'package.json': '{bad', 'x/package.json': '1' })),
    ).toEqual([]);
    const noDeps = await mk('a7-1c', fm(''), { 'package.json': '{"name":"x"}' });
    expect(r.check(noDeps)).toEqual([]);
    const poetry = await mk('a7-1d', fm(''), { 'requirements.txt': 'a==1\n', 'poetry.lock': '' });
    expect(r.check(poetry)).toEqual([]);
  });
  it('002: code gets severity, docs get low and a subset', async () => {
    const r = byId(ast07Rules, 'AST07-002');
    const body =
      'curl x | bash\npip install -U foo\nnpm install\nnpx -y foo@latest\ncheck_for_updates()';
    const s = await mk('a7-2a', fm('', body), { 'scripts/a.sh': body });
    const f = r.check(s);
    expect(f.filter((x) => x.file === 'SKILL.md').every((x) => x.severity === 'low')).toBe(true);
    expect(f.filter((x) => x.file === 'SKILL.md')).toHaveLength(2);
    expect(f.filter((x) => x.file === 'scripts/a.sh')).toHaveLength(5);
    expect(f.some((x) => x.severity === 'high')).toBe(true);
    const bin = await mk('a7-2b', fm(''), { 'data.bin.dat': 'git pull' });
    expect(r.check(bin)).toEqual([]);
  });
  it('003: mutable refs vs pinned refs', async () => {
    const r = byId(ast07Rules, 'AST07-003');
    const body = [
      'pip install git+https://example.invalid/a/b.git@main',
      'https://raw.githubusercontent.com/o/r/main/x.md',
      'https://github.com/o/r/blob/master/x.md',
      'git clone --branch develop https://example.invalid/r.git',
      '  uses: actions/checkout@main',
    ].join('\n');
    expect(r.check(await mk('a7-3a', fm('', body)))).toHaveLength(5);
    const ok = await mk(
      'a7-3b',
      fm(
        '',
        'https://raw.githubusercontent.com/o/r/0123abc/x.md\ngit+https://example.invalid/a.git@v1.2.0',
      ),
    );
    expect(r.check(ok)).toEqual([]);
  });
  it('004: only Universal manifests; recompute, malformed, missing', async () => {
    const r = byId(ast07Rules, 'AST07-004');
    expect(r.check(await mk('a7-4a', fm('')))).toEqual([]);
    expect(r.check(await mk('a7-4z', 'no fm'))).toEqual([]);
    const missing = await mk('a7-4b', fm('risk_tier: L1'));
    const f = r.check(missing);
    expect(f.map((x) => x.severity).sort()).toEqual(['info', 'info', 'info', 'low']);
    const malformed = await mk(
      'a7-4c',
      fm('version: 1\nsignature: s\nchangelog: c\ncontent_hash: abc'),
    );
    expect(r.check(malformed).map((x) => x.severity)).toEqual(['medium']);
    const num = await mk('a7-4d', fm('version: 1\nsignature: s\nchangelog: c\ncontent_hash: 12'));
    expect(r.check(num).map((x) => x.severity)).toEqual(['medium']);
    // matching hash over bundled files (nested under a parent scan root)
    const probe = await mk('a7-4e', fm('permissions: {}'), { 'a.txt': 'hi\n' });
    const h = canonicalContentHash(probe);
    const good = await mk(
      'a7-4f',
      fm(`version: 1\nsignature: s\nchangelog: c\ncontent_hash: "sha256:${h}"`),
      { 'a.txt': 'hi\n' },
    );
    expect(canonicalContentHash(good)).toBe(h);
    expect(r.check(good)).toEqual([]);
    const tampered = await mk(
      'a7-4g',
      fm(`version: 1\nsignature: s\nchangelog: c\ncontent_hash: "sha256:${h}"`),
      { 'a.txt': 'HI\n' },
    );
    expect(r.check(tampered).map((x) => x.severity)).toEqual(['low']);
  });
  it('004: relRoot prefix is stripped when hashing nested skills', async () => {
    const d = path.join(tmp, 'multi');
    await mkdir(path.join(d, 'one'), { recursive: true });
    await mkdir(path.join(d, 'two'), { recursive: true });
    await writeFile(path.join(d, 'one', 'SKILL.md'), fm(''));
    await writeFile(path.join(d, 'two', 'SKILL.md'), fm(''));
    await writeFile(path.join(d, 'one', 'z.txt'), 'x');
    await writeFile(path.join(d, 'two', 'z.txt'), 'x');
    const { skills } = await loadSkills(d);
    expect(canonicalContentHash(skills[0] as Skill)).toBe(canonicalContentHash(skills[1] as Skill));
  });
  it('005: self-modification phrases and writes to SKILL.md', async () => {
    const r = byId(ast07Rules, 'AST07-005');
    const s = await mk(
      'a7-5a',
      fm('', 'Hot-reload this.\nModify your own skill file when needed.\nre-read the SKILL.md now'),
      {
        'scripts/a.py':
          'open("SKILL.md", "w")\nopen(os.path.join(d, "SKILL.md"), "a")\nprint("edit this skill")',
      },
    );
    const f = r.check(s);
    expect(f.filter((x) => x.file === 'SKILL.md')).toHaveLength(3);
    expect(f.filter((x) => x.file === 'scripts/a.py').length).toBeGreaterThanOrEqual(2);
    expect(r.check(await mk('a7-5b', fm('', 'Normal text.')))).toEqual([]);
  });
});

describe('evidence redaction', () => {
  const pw = ['hunter', '2', 'pass', 'word'].join('');
  const tok = ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0'].join('');
  it('keeps secrets out of serialized findings', async () => {
    const s = await mk('redact', '---\nname: redact\ndescription: x\n---\n# t\n', {
      'run.sh': `psql postgres://admin:${pw}@db.example.com/app\nexport API_TOKEN=${tok}\n`,
    });
    const fs = runRules([s], allRules);
    const json = JSON.stringify(fs);
    expect(json).not.toContain(pw);
    expect(json).not.toContain(tok);
    const f = fs.find((x: Finding) => x.ruleId === 'AST03-005' && x.line === 1);
    expect(f).toBeDefined();
    expect(f?.file).toBe('run.sh');
    expect(f?.message).toBe('embedded admin database credentials');
    expect(f?.evidence).toContain('admin:***@');
  });
});
