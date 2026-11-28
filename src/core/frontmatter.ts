import { parse } from 'yaml';
import type { Frontmatter } from './types.js';

export interface ParsedSkillMd {
  frontmatter: Frontmatter;
  body: string;
}

export function parseSkillMd(text: string): ParsedSkillMd {
  const src = text.startsWith('\uFEFF') ? text.slice(1) : text;
  const lines = src.split(/\r?\n/);
  if (lines[0]?.trimEnd() !== '---') {
    return { frontmatter: { present: false, bodyStartLine: 1 }, body: src };
  }
  let end = -1;
  for (let i = 1; i < lines.length; i++) {
    const l = (lines[i] ?? '').trimEnd();
    if (l === '---' || l === '...') {
      end = i;
      break;
    }
  }
  if (end === -1) {
    return {
      frontmatter: {
        present: true,
        error: 'frontmatter is not terminated by a closing "---"',
        bodyStartLine: 1,
      },
      body: src,
    };
  }
  const body = lines.slice(end + 1).join('\n');
  const bodyStartLine = end + 2;
  try {
    const data: unknown = parse(lines.slice(1, end).join('\n'), {
      maxAliasCount: 100,
      uniqueKeys: true,
    });
    return { frontmatter: { present: true, data, bodyStartLine }, body };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      frontmatter: {
        present: true,
        error: `invalid YAML: ${msg.split('\n')[0] ?? msg}`,
        bodyStartLine,
      },
      body,
    };
  }
}
