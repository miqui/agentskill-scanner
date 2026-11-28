import { runRules, sortFindings } from './engine.js';
import { loadSkills } from './loader.js';
import { rules as defaultRules } from '../rules/index.js';
import type { ScanOptions, ScanResult } from './types.js';

export async function scan(target: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const { skills, findings: loadFindings } = await loadSkills(target, opts.limits);
  const ruleFindings = runRules(skills, opts.rules ?? defaultRules);
  return {
    target,
    skills: skills.map((s) => ({ name: s.dirName, path: s.relRoot === '' ? '.' : s.relRoot })),
    findings: sortFindings([...loadFindings, ...ruleFindings]),
  };
}
