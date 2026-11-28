export { scan } from './core/scan.js';
export { runRules, sortFindings } from './core/engine.js';
export { loadSkills } from './core/loader.js';
export { rules } from './rules/index.js';
export { formatText, formatJson, formatSarif } from './reporters/index.js';
export { SEVERITIES, DEFAULT_LIMITS } from './core/types.js';
export type {
  Finding,
  Rule,
  Severity,
  Skill,
  SkillFile,
  ScanOptions,
  ScanResult,
  Limits,
} from './core/types.js';
export { VERSION } from './version.js';
import { VERSION } from './version.js';

export function version(): string {
  return VERSION;
}
