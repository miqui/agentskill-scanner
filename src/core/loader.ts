import { lstat, open, readdir, readFile, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { parseSkillMd } from './frontmatter.js';
import { redactSecrets } from './redact.js';
import { DEFAULT_LIMITS } from './types.js';
import type { Finding, Limits, Skill, SkillFile } from './types.js';

export interface LoadResult {
  skills: Skill[];
  findings: Finding[];
}

const SKILL_FILE = 'SKILL.md';

function scanFinding(
  ruleId: string,
  severity: Finding['severity'],
  message: string,
  file: string,
  evidence?: string,
): Finding {
  const f: Finding = { ruleId, astId: 'AST08', severity, message, file, line: 1 };
  if (evidence !== undefined) f.evidence = redactSecrets(evidence);
  return f;
}

const posix = (p: string): string => p.split(path.sep).join('/');
const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const byName = (a: { name: string }, b: { name: string }): number =>
  a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

export function isBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return false;
  } catch {
    return true;
  }
}

/** Find skill directories under `dir` (not descending into skills). */
async function discover(
  dir: string,
  depth: number,
  limits: Limits,
  scanRoot: string,
  out: string[],
  findings: Finding[],
): Promise<void> {
  const rel = posix(path.relative(scanRoot, dir)) || '.';
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (e) {
    findings.push(scanFinding('SCAN-001', 'medium', `cannot read directory: ${errMsg(e)}`, rel));
    return;
  }
  if (entries.some((e) => e.name === SKILL_FILE && (e.isFile() || e.isSymbolicLink()))) {
    out.push(dir);
    return;
  }
  if (depth >= limits.maxDepth) {
    findings.push(
      scanFinding(
        'SCAN-002',
        'low',
        'maximum directory depth reached; deeper skills not scanned',
        rel,
      ),
    );
    return;
  }
  for (const e of entries.sort(byName)) {
    if (e.isDirectory() && e.name !== '.git' && e.name !== 'node_modules') {
      await discover(path.join(dir, e.name), depth + 1, limits, scanRoot, out, findings);
    }
  }
}

async function readHead(abs: string): Promise<Buffer> {
  const fh = await open(abs, 'r');
  try {
    const b = Buffer.alloc(8000);
    const { bytesRead } = await fh.read(b, 0, 8000, 0);
    return b.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}

async function collectFiles(
  skillRoot: string,
  scanRoot: string,
  limits: Limits,
  findings: Finding[],
): Promise<SkillFile[]> {
  const files: SkillFile[] = [];
  const realRoot = await realpath(skillRoot);
  let count = 0;
  let truncated = false;

  const walk = async (dir: string, depth: number): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (e) {
      findings.push(
        scanFinding(
          'SCAN-001',
          'medium',
          `cannot read directory: ${errMsg(e)}`,
          posix(path.relative(scanRoot, dir)),
        ),
      );
      return;
    }
    for (const e of entries.sort(byName)) {
      if (truncated) return;
      const abs = path.join(dir, e.name);
      const rel = posix(path.relative(scanRoot, abs));
      if (e.name === '.git' && e.isDirectory()) continue;
      if (e.isSymbolicLink()) {
        let target: string;
        let escapes = true;
        try {
          target = await realpath(abs);
          escapes = !(target === realRoot || target.startsWith(realRoot + path.sep));
        } catch {
          target = '(broken)';
        }
        findings.push(
          scanFinding(
            'SCAN-003',
            escapes ? 'high' : 'low',
            escapes
              ? 'symlink points outside the skill directory (not followed)'
              : 'symlink inside skill directory (not followed)',
            rel,
            `-> ${target}`,
          ),
        );
        continue;
      }
      if (e.isDirectory()) {
        if (depth >= limits.maxDepth) {
          findings.push(
            scanFinding(
              'SCAN-002',
              'low',
              'maximum directory depth reached; contents not scanned',
              rel,
            ),
          );
        } else {
          await walk(abs, depth + 1);
        }
        continue;
      }
      if (!e.isFile()) {
        findings.push(scanFinding('SCAN-004', 'medium', 'special file skipped', rel));
        continue;
      }
      if (++count > limits.maxFiles) {
        truncated = true;
        findings.push(
          scanFinding(
            'SCAN-005',
            'medium',
            `more than ${limits.maxFiles} files; remaining files not scanned`,
            rel,
          ),
        );
        return;
      }
      try {
        const st = await lstat(abs);
        if (st.size > limits.maxFileSize) {
          files.push({ path: rel, size: st.size, isText: !isBinary(await readHead(abs)) });
          findings.push(
            scanFinding(
              'SCAN-006',
              'medium',
              `file exceeds size limit (${st.size} > ${limits.maxFileSize} bytes); content not analyzed`,
              rel,
            ),
          );
          continue;
        }
        const buf = await readFile(abs);
        const text = !isBinary(buf);
        const sf: SkillFile = { path: rel, size: st.size, isText: text };
        if (text) sf.content = buf.toString('utf8');
        else
          findings.push(
            scanFinding('SCAN-007', 'low', 'binary file cannot be statically analyzed', rel),
          );
        files.push(sf);
      } catch (err) {
        findings.push(scanFinding('SCAN-008', 'medium', `cannot read file: ${errMsg(err)}`, rel));
      }
    }
  };
  await walk(skillRoot, 0);
  return files;
}

async function loadSkillMd(
  dir: string,
  skillMdPath: string,
  limits: Limits,
  findings: Finding[],
): Promise<string | undefined> {
  const mdAbs = path.join(dir, SKILL_FILE);
  try {
    const mdStat = await lstat(mdAbs);
    if (mdStat.isSymbolicLink()) {
      findings.push(
        scanFinding('SCAN-003', 'high', `${SKILL_FILE} is a symlink (not followed)`, skillMdPath),
      );
      return undefined;
    }
    if (mdStat.size > limits.maxFileSize) {
      findings.push(
        scanFinding(
          'SCAN-006',
          'high',
          `${SKILL_FILE} exceeds size limit; skill not analyzed`,
          skillMdPath,
        ),
      );
      return undefined;
    }
    const buf = await readFile(mdAbs);
    if (isBinary(buf)) {
      findings.push(
        scanFinding(
          'SCAN-007',
          'high',
          `${SKILL_FILE} is not valid UTF-8 text; skill not analyzed`,
          skillMdPath,
        ),
      );
      return undefined;
    }
    return buf.toString('utf8');
  } catch (e) {
    findings.push(
      scanFinding('SCAN-008', 'high', `cannot read ${SKILL_FILE}: ${errMsg(e)}`, skillMdPath),
    );
    return undefined;
  }
}

export async function loadSkills(
  target: string,
  overrides: Partial<Limits> = {},
): Promise<LoadResult> {
  const limits: Limits = { ...DEFAULT_LIMITS, ...overrides };
  const findings: Finding[] = [];
  const skills: Skill[] = [];
  const scanRoot = path.resolve(target);

  try {
    const st = await stat(scanRoot);
    if (!st.isDirectory()) {
      findings.push(scanFinding('SCAN-009', 'high', 'path is not a directory', '.'));
      return { skills, findings };
    }
  } catch (e) {
    findings.push(scanFinding('SCAN-009', 'high', `cannot access path: ${errMsg(e)}`, '.'));
    return { skills, findings };
  }

  const dirs: string[] = [];
  await discover(scanRoot, 0, limits, scanRoot, dirs, findings);
  if (dirs.length === 0) {
    findings.push(scanFinding('SCAN-010', 'high', `no ${SKILL_FILE} found`, '.'));
    return { skills, findings };
  }

  for (const dir of dirs) {
    const relRoot = posix(path.relative(scanRoot, dir));
    const skillMdPath = relRoot ? `${relRoot}/${SKILL_FILE}` : SKILL_FILE;
    const skillMd = await loadSkillMd(dir, skillMdPath, limits, findings);
    if (skillMd === undefined) continue;
    const { frontmatter, body } = parseSkillMd(skillMd);
    const files = await collectFiles(dir, scanRoot, limits, findings);
    skills.push({
      dirName: path.basename(dir),
      root: dir,
      relRoot,
      skillMdPath,
      skillMd,
      frontmatter,
      body,
      files,
    });
  }
  return { skills, findings };
}
