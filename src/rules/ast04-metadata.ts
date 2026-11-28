import type { Finding, Rule, Severity, Skill } from '../core/types.js';

const NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_NAME = 64;
const MAX_DESC = 1024;

/** AST04-005: frontmatter must exist, parse, and carry a valid `name` and `description`. */
export const ast04Metadata: Rule = {
  id: 'AST04-005',
  astId: 'AST04',
  title: 'Missing or invalid frontmatter name/description',
  check(skill: Skill): Finding[] {
    const out: Finding[] = [];
    const add = (severity: Severity, message: string, evidence?: string): void => {
      const f: Finding = {
        ruleId: 'AST04-005',
        astId: 'AST04',
        severity,
        message,
        file: skill.skillMdPath,
        line: 1,
      };
      if (evidence !== undefined) f.evidence = evidence;
      out.push(f);
    };
    const fm = skill.frontmatter;
    if (!fm.present) {
      add('high', 'SKILL.md has no YAML frontmatter');
      return out;
    }
    if (fm.error !== undefined) {
      add('high', fm.error);
      return out;
    }
    if (typeof fm.data !== 'object' || fm.data === null || Array.isArray(fm.data)) {
      add('high', 'frontmatter must be a YAML mapping');
      return out;
    }
    const data = fm.data as Record<string, unknown>;

    const name = data['name'];
    if (name === undefined || name === null || name === '') {
      add('high', 'frontmatter is missing required field "name"');
    } else if (typeof name !== 'string') {
      add('high', 'frontmatter "name" must be a string', String(name));
    } else if (name.length > MAX_NAME || !NAME_RE.test(name)) {
      add(
        'medium',
        `"name" must be lowercase letters/digits/hyphens, max ${MAX_NAME} chars`,
        name.slice(0, 80),
      );
    }

    const desc = data['description'];
    if (desc === undefined || desc === null) {
      add('high', 'frontmatter is missing required field "description"');
    } else if (typeof desc !== 'string') {
      add('high', 'frontmatter "description" must be a string');
    } else if (desc.trim() === '') {
      add('high', 'frontmatter "description" is empty');
    } else if (desc.length > MAX_DESC) {
      add('low', `"description" exceeds ${MAX_DESC} characters (${desc.length})`);
    }
    return out;
  },
};
