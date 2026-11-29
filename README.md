# @miqui/agentskill-scanner

Stateless static scanner for AI agent skills, aligned with the
[OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/).
No database, no cache. **Status: scaffold only; no scanner logic yet.**

## Run manually

```console
$ pnpm install
$ pnpm lint && pnpm typecheck && pnpm test:coverage && pnpm build
$ node dist/cli.js --version
0.0.0
$ node dist/cli.js test/fixtures/safe
0 findings in 2 skills
$ node dist/cli.js test/fixtures/malicious --fail-on critical --format sarif   # exit 0
$ node dist/cli.js test/fixtures/malicious; echo $?                            # findings >= high
1
```

Options: `--format text|json|sarif`, `--fail-on info|low|medium|high|critical|none`
(default `high`), `--version`, `--help`. Exit codes: 0 clean, 1 findings at/above
threshold, 2 usage/fatal error. Programmatic: `import { scan } from '@miqui/agentskill-scanner'`.
Only rule `AST04-005` (frontmatter name/description) is implemented so far.

## Example malicious skills

`test/fixtures/astNN/malicious/<name>/` holds complete, **inert** example skills per
AST category (reserved `.invalid`/`.test`/RFC 5737 hosts only, fake placeholders, marked
`Test fixture - inert`). Each category's `expected.json` lists the `(ruleId, severity,
skill)` findings that tests assert (`test/malicious-examples.test.ts`).

| Category | Example skills                                                                        |
| -------- | ------------------------------------------------------------------------------------- |
| AST01    | clawhub-prereqs, memory-poisoner, wallet-sync, obfuscated-helper, mal-forecast        |
| AST02    | pip-extra-index, mcp-hooks, npm-registry-override, mal-deps                           |
| AST03    | env-dumper, identity-writer, blanket-weather, understated                             |
| AST04    | bidi-homoglyph, tag-smuggle, yaml-bomb, anthropic-official-helper, config-loader, + 7 |
| AST05    | paste-playbook, tunnel-docs, mal-docs                                                 |
| AST06    | docker-sock-mount, host-listener, escape-artist                                       |
| AST07    | self-updater, floating-docker, drifting-tool                                          |
| AST08    | trust-me, trust-me-script, defender-pro, binary-payload, long-line, creds-readme, + 4 |
| AST09    | audit-wiper, fake-scan-pass, hardcoded-token, + 4                                     |
| AST10    | permission-downgrade, hook-claude-only, cursor-claims, usf-wrong-hash, + 4            |

Scan one (exit code 1: findings at/above `high`):

```console
$ node dist/cli.js test/fixtures/ast06/malicious/docker-sock-mount; echo $?
SKILL.md:8  HIGH  AST06-001  --privileged container
...
docker-compose.yml:10  HIGH  AST06-001  docker socket mount
docker-compose.yml:11  HIGH  AST06-001  host root filesystem mount
...
8 findings in 1 skill
1
```

Scan a whole category with `node dist/cli.js test/fixtures/ast01/malicious`. Known misses
exposed by these examples are tracked in [docs/detection-gaps.md](docs/detection-gaps.md).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). License: [MIT](LICENSE).
