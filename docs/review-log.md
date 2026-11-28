# Review log

## R1 — spec completeness + CI review

**Spec (`docs/rules-spec.md`)**

- Read `checklist.md`, `skill-scanner-integration.md`, `universal-skill-format.md`, `examples/` (listing + `reference-enforcement-pattern.md`), `proposals/ast-fixture-corpus/` (`proposal.md`, `vector-ast09-deny-network-egress.json`).
- Added §7: per-file provenance and a checklist → rule mapping.
- Fixture paths changed to `test/fixtures/astNN/…`, matching `scan-self.yml`. Added the `expected.json` convention based on the upstream corpus vocabulary.
- Resolved AST08-001 ID ambiguity. Added AST08-006 (credential scan, checklist 8.3). Expanded AST10-006 to the USF validation requirements. Made the AST09-005 SARIF join-key claim concrete (verified). Added a hash-notation convention (`sha256:` vs bare hex).
- Upstream finding: the fixture corpus holds only AST09 runtime-enforcement vectors, so no 1:1 reconciliation with the static fixtures is possible.
- Still open (§6): blob SHA pinning, `threat-intelligence.md`, `solutions.md`, `trust-boundary-model.md`, `examples/ast09-execution-receipts/`, the second corpus vector.

**CI (`.github/workflows`)**

- Pinned SHAs: all 6 action SHAs resolve to real commits and match their tag comments (GitHub API check).
- `ci.yml`: the matrix job produced checks named `test (22)`/`test (24)`, so a required check `test` would never report. Renamed the matrix job to `test-matrix` and added an aggregate `test` job (`needs`, `if: always()`, fails unless the matrix result is `success`). Added a timeout.
- `security.yml`: CodeQL job now has `actions: read` (required for some private-repo setups) and `build-mode: none`. Commented that `audit` is advisory (`continue-on-error`).
- `release.yml`: the NPM token was exposed to every step through job-level `env`. It is now only in the publish step's env; the job-level `HAS_NPM_TOKEN` boolean gates the steps.
- Permissions are least-privilege: top-level `contents: read`; `security-events: write` only on codeql; `id-token: write` only on release.
- Job names confirmed: lint, typecheck, test, build (ci.yml); codeql, dependency-review, audit (security.yml).
- Not done: `actionlint` was not run (not installed); YAML was reviewed manually.
