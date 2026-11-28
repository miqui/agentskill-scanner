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

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). License: [MIT](LICENSE).
