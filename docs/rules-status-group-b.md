# Implementation status — Group B (AST03, AST06, AST07)

Files: `src/rules/ast03-overprivileged.ts`, `ast06-isolation.ts`, `ast07-drift.ts`, shared `group-b-util.ts`.
Fixtures: `test/fixtures/ast0{3,6,7}/{safe,malicious}/` + `expected.json`. Tests: `test/group-b.test.ts`.

## Implemented

AST03-001…007, AST06-001…005, AST07-001…005. Each rule's JSDoc lists its false-positive limits.

## Skipped / reduced

- **AST07-006** (local-baseline diff mode): needs a user-supplied baseline input; `Rule.check(skill)` has no options channel. Not implemented.
- AST06-002 symlink check: already covered by loader findings (SCAN-*), not duplicated.
- AST03-001/002 read frontmatter only (no separate `manifest.json`/`skill.json`).
- AST07-004 hash recomputation uses a scanner-defined canonicalisation (SHA-256 over non-SKILL.md text files, sorted by relative path, hashed as `JSON.stringify([[path, content], ...])`) because the spec does not fix one; mismatch is `low`. Signatures are not verified.
- AST07-001: only package.json, requirements.txt, Dockerfile parsed (no pyproject/Cargo/go.mod); lockfiles are not validated against manifests.
- AST07-002: `curl|sh` is only flagged in code files (docs-level is AST01's domain).
