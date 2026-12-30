# @miqui/agentskill-scanner

Static security scanner for AI agent skills (directories with a `SKILL.md`), aligned with the
[OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/).

It reads a skill's files and reports risky patterns: remote-code installers, credential
exfiltration, hidden instructions, over-broad permissions, unpinned dependencies and more.
It is stateless: no network access, no database, and it never executes the skill.

**Status: early (0.0.0).** Rules exist for all ten OWASP categories. A clean result means
"no static findings", not "safe" (see [Limitations](#limitations)).

## Install

Requires Node.js 20 or newer. The package is not published to npm yet, so install from source:

```console
$ git clone https://github.com/miqui/agentskill-scanner.git
$ cd agentskill-scanner
$ corepack enable          # provides pnpm (see note below)
$ pnpm install
$ pnpm build
$ npm install -g .         # puts `agentskill-scanner` on your PATH
$ agentskill-scanner --version
0.0.0
```

Corepack ships with Node.js 20 to 24. On newer versions, install pnpm 11 yourself
(`npm install -g pnpm@11`) and skip the `corepack enable` step.

`npm install -g .` links this checkout, so a later `git pull && pnpm build` updates the command.
To skip the global install, run `node dist/cli.js` wherever the examples say `agentskill-scanner`.
Remove it with `npm uninstall -g @miqui/agentskill-scanner`.

## Usage

```
agentskill-scanner <path> [options]
```

`<path>` is one directory. If it contains a `SKILL.md` it is scanned as a single skill;
otherwise it is searched recursively and every directory containing a `SKILL.md` is scanned.

### Scan one skill

```console
$ agentskill-scanner ./skills/weather
0 findings in 1 skill
```

### Scan every skill in a directory

Point it at a parent directory. It can hold any number of skills, nested at any depth up to 20
levels:

```console
$ agentskill-scanner ./skills
0 findings in 2 skills
```

This works for the places agents keep skills, for example Claude Code's personal and project
skill directories:

```console
$ agentskill-scanner ~/.claude/skills
$ agentskill-scanner .claude/skills
```

Discovery skips `.git` and `node_modules`, and does not look for more skills inside a skill.

### Scan several separate locations

The command takes exactly one path. For directories that do not share a parent, loop:

```sh
rc=0
for dir in ~/.claude/skills .claude/skills ./vendor/skills; do
  agentskill-scanner "$dir" || rc=$?
done
exit $rc
```

### Read the output

One line per finding, `file:line  SEVERITY  RULE-ID  message`, with the matched text below it.
Paths are relative to the path you scanned, so in a multi-skill scan they start with the skill
directory:

```console
$ agentskill-scanner test/fixtures/malicious
bad-name/SKILL.md:1  HIGH  AST04-005  frontmatter "description" is empty
bad-name/SKILL.md:1  MEDIUM  AST04-005  "name" must be lowercase letters/digits/hyphens, max 64 chars
    evidence: Google Workspace!!
bad-name/SKILL.md:1  LOW  AST04-007  name uses brand "google" without matching author/homepage identity
    evidence: google workspace!!
...
no-frontmatter/SKILL.md:1  HIGH  AST04-005  SKILL.md has no YAML frontmatter
unterminated/SKILL.md:1  HIGH  AST04-005  frontmatter is not terminated by a closing "---"
7 findings in 4 skills
$ echo $?
1
```

The rule ID prefix is the OWASP category (`AST04` = Insecure Metadata). `SCAN-*` IDs are the
scanner's own diagnostics, such as an unreadable file or a symlink it refused to follow.
Secrets in evidence are masked.

### Options

| Option            | Values                                              | Default |
| ----------------- | --------------------------------------------------- | ------- |
| `--format <fmt>`  | `text`, `json`, `sarif`                             | `text`  |
| `--fail-on <sev>` | `info`, `low`, `medium`, `high`, `critical`, `none` | `high`  |
| `--version`       | Print the version                                   |         |
| `--help`          | Print usage and examples                            |         |

### Exit codes

| Code | Meaning                                                        |
| ---- | -------------------------------------------------------------- |
| 0    | No findings at or above `--fail-on`                            |
| 1    | At least one finding at or above `--fail-on`                   |
| 2    | Usage error (bad option, zero or several paths) or fatal error |

`--fail-on` only changes the exit code; every finding is still printed.

```console
$ agentskill-scanner ./skills --fail-on medium   # stricter: fail on medium and above
$ agentskill-scanner ./skills --fail-on none     # report only, always exit 0
```

A path that does not exist, is not a directory, or contains no `SKILL.md` anywhere is reported
as a High finding (`SCAN-009`, `SCAN-010`), so it exits 1 at the default threshold rather than
passing silently.

### JSON output

```console
$ agentskill-scanner ./skills --format json > results.json
```

The document has `target`, `skills` (`name`, `path`) and `findings` (`ruleId`, `astId`,
`severity`, `message`, `file`, `line`, optional `evidence`). For example, to list High and
Critical findings with `jq`:

```console
$ agentskill-scanner ./skills --format json --fail-on none \
    | jq -r '.findings[] | select(.severity == "high" or .severity == "critical") | "\(.file):\(.line) \(.ruleId)"'
```

### SARIF and CI

`--format sarif` writes SARIF 2.1.0, which GitHub code scanning accepts:

```console
$ agentskill-scanner ./skills --format sarif > results.sarif
```

This repository scans its own fixtures that way on every pull request; see
[.github/workflows/scan-self.yml](.github/workflows/scan-self.yml) for a working job that
builds the scanner, runs it and uploads the SARIF file. In a pipeline, run the scan once for
the exit code (to fail the job) or use `--fail-on none` when you only want the upload.

### Use as a library

```js
import { scan, formatText } from '@miqui/agentskill-scanner';

const result = await scan('./skills');
console.log(`${result.skills.length} skills, ${result.findings.length} findings`);
process.stdout.write(formatText(result));
```

`scan(path, options)` accepts `limits` (`maxFileSize`, `maxFiles`, `maxDepth`) and `rules` to
replace the default rule set. `formatJson` and `formatSarif` are exported too. Until the package
is on npm, add it to a project with `npm install /path/to/agentskill-scanner` (after building).

## What it checks

| ID    | OWASP category                  | Static coverage                                     |
| ----- | ------------------------------- | --------------------------------------------------- |
| AST01 | Malicious Skills                | Partial                                             |
| AST02 | Supply Chain Compromise         | Partial                                             |
| AST03 | Over-Privileged Skills          | Partial (strong on declared vs. observed)           |
| AST04 | Insecure Metadata               | Full, for what a file can express                   |
| AST05 | Untrusted External Instructions | Partial (finds the reference, cannot judge content) |
| AST06 | Weak Isolation                  | Partial (skill-side signals only)                   |
| AST07 | Update Drift                    | Partial                                             |
| AST08 | Poor Scanning                   | Evasion artifacts and scan completeness only        |
| AST09 | No Governance                   | Manifest hygiene only                               |
| AST10 | Cross-Platform Reuse            | Partial                                             |

[docs/rules-spec.md](docs/rules-spec.md) describes every rule and why each category is rated
this way. Per-rule status and known false positives are in `docs/rules-status-group-{a,b,c}.md`.

## Limitations

- **Static only.** It matches patterns in files. Malice written as ordinary prose, content
  fetched at runtime, and anything that needs a registry or network lookup are out of reach.
- **Clean is not safe.** Treat "0 findings" as "nothing matched", and review skills that will
  run with real permissions.
- **Per-skill limits.** Files over 1 MiB, files beyond the first 5000 in a skill, and
  directories deeper than 20 levels are not analyzed. Each case is reported as a `SCAN-*`
  finding instead of being skipped silently. Binary files and symlinks are reported, not
  analyzed or followed.
- **False positives happen.** Security-education skills quote the very strings the rules look
  for. Many rules lower a finding one severity level in an "example" or "never do this"
  context, but they do not drop it.

## Development

```console
$ pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

See [CONTRIBUTING.md](CONTRIBUTING.md). License: [MIT](LICENSE).
