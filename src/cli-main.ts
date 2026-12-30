import { parseArgs } from 'node:util';
import { severityRank } from './core/engine.js';
import { scan } from './core/scan.js';
import { SEVERITIES } from './core/types.js';
import type { Severity } from './core/types.js';
import { formatJson, formatSarif, formatText } from './reporters/index.js';
import { VERSION } from './version.js';

export const USAGE = `Usage: agentskill-scanner <path> [options]

  <path>              A skill directory (containing SKILL.md), or a directory that
                      holds any number of skills; it is searched recursively

Options:
  --format <fmt>      text (default) | json | sarif
  --fail-on <sev>     info | low | medium | high (default) | critical | none
  --version           Print version
  --help              Print this help

Examples:
  agentskill-scanner ./my-skill                      Scan one skill
  agentskill-scanner ~/.claude/skills                Scan every skill under a directory
  agentskill-scanner ./skills --fail-on medium       Fail on medium findings and above
  agentskill-scanner ./skills --format sarif > results.sarif

Exit codes: 0 clean, 1 findings at/above --fail-on, 2 usage or fatal error
`;

export interface Io {
  out: (s: string) => void;
  err: (s: string) => void;
}

export async function runCli(argv: string[], io: Io): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'high' },
        version: { type: 'boolean', default: false },
        help: { type: 'boolean', default: false },
      },
    });
  } catch (e) {
    io.err(`error: ${e instanceof Error ? e.message : String(e)}\n${USAGE}`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    io.out(USAGE);
    return 0;
  }
  if (values.version) {
    io.out(`${VERSION}\n`);
    return 0;
  }
  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'sarif') {
    io.err(`error: invalid --format "${format}"\n${USAGE}`);
    return 2;
  }
  const failOn = values['fail-on'];
  if (failOn !== 'none' && !(SEVERITIES as readonly string[]).includes(failOn)) {
    io.err(`error: invalid --fail-on "${failOn}"\n${USAGE}`);
    return 2;
  }
  const target = positionals[0];
  if (positionals.length !== 1 || target === undefined) {
    io.err(`error: expected exactly one <path>\n${USAGE}`);
    return 2;
  }
  try {
    const result = await scan(target);
    io.out(
      format === 'json'
        ? formatJson(result)
        : format === 'sarif'
          ? formatSarif(result)
          : formatText(result),
    );
    if (failOn === 'none') return 0;
    const threshold = severityRank(failOn as Severity);
    return result.findings.some((f) => severityRank(f.severity) >= threshold) ? 1 : 0;
  } catch (e) {
    io.err(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 2;
  }
}
