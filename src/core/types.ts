export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface Finding {
  /** Rule id, e.g. `AST04-005`. Loader/engine findings use `SCAN-*`. */
  ruleId: string;
  /** OWASP Agentic Skills Top 10 category, e.g. `AST04`. */
  astId: string;
  severity: Severity;
  message: string;
  /** Path relative to the scan root, POSIX separators. */
  file: string;
  /** 1-based line. */
  line: number;
  evidence?: string;
}

export interface SkillFile {
  /** Path relative to the scan root, POSIX separators. */
  path: string;
  size: number;
  isText: boolean;
  /** Full UTF-8 content for text files within the size limit; otherwise undefined. */
  content?: string;
}

export interface Frontmatter {
  present: boolean;
  /** Parsed YAML value (any type) when parsing succeeded. */
  data?: unknown;
  /** Parse/structure error message, if any. */
  error?: string;
  /** 1-based line where the body starts. */
  bodyStartLine: number;
}

export interface Skill {
  /** Directory name of the skill. */
  dirName: string;
  /** Absolute skill directory. */
  root: string;
  /** Skill directory relative to the scan root ('' when it is the scan root). */
  relRoot: string;
  /** Path of SKILL.md relative to the scan root. */
  skillMdPath: string;
  skillMd: string;
  frontmatter: Frontmatter;
  body: string;
  files: SkillFile[];
}

export interface Rule {
  id: string;
  astId: string;
  title: string;
  check(skill: Skill): Finding[];
}

export interface Limits {
  maxFileSize: number;
  maxFiles: number;
  maxDepth: number;
}

export const DEFAULT_LIMITS: Limits = {
  maxFileSize: 1024 * 1024,
  maxFiles: 5000,
  maxDepth: 20,
};

export interface ScanOptions {
  limits?: Partial<Limits>;
  /** Override rules (defaults to the registered rule set). */
  rules?: Rule[];
}

export interface ScanResult {
  /** The path that was scanned, as given. */
  target: string;
  skills: { name: string; path: string }[];
  findings: Finding[];
}
