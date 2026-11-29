# Implementation status — Group C (AST04 remainder, AST08, AST09, AST10)

Files: `src/rules/ast04-metadata.ts` (extended), `ast08-scanning.ts`, `ast09-governance.ts`, `ast10-crossplatform.ts`, shared helpers in `util.ts`. Fixtures: `test/fixtures/ast{04,08,09,10}/{safe,malicious}` + `expected.json`.

| Rule      | Status      | Notes                                                                                                                                                               |
| --------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| AST04-001 | done        | unsafe tags (frontmatter + `.yml/.yaml`), alias count > 50, duplicate keys / multi-doc frontmatter (from parser error), multi-doc YAML files (low)                  |
| AST04-002 | done        | code files only (not `.md`)                                                                                                                                         |
| AST04-003 | done        | zero-width/bidi/tag/control chars in every text file (BOM at offset 0 exempt); Latin+Cyrillic homoglyph tokens                                                      |
| AST04-004 | done        | base64/hex frontmatter values, >2000-char values, instruction-like HTML comments and image alt text in SKILL.md. Link-reference definitions not covered.            |
| AST04-005 | extended    | original behavior kept; adds semver `version` and `risk_tier` ∈ L0..L3 (low). Unknown-key checks not implemented.                                                   |
| AST04-006 | done        | `network`/`shell` declared denied vs code use; `risk_tier` L0/L1 vs destructive ops                                                                                 |
| AST04-007 | done        | small bundled brand list; name tokens only; identity = author/homepage/repository/publisher text                                                                    |
| AST04-008 | partial     | name vs dir name, vs other manifests, `signing_key` without `signature`. No signature verification; no author/homepage domain comparison.                           |
| AST04-009 | done        | package.json install-time scripts, install commands in `requires`/`install`/`postinstall`                                                                           |
| AST08-001 | done        | sub-kind in message prefix `[evasion:<kind>]` (no `properties` field exists on `Finding`): padding, long-line, encoded-blob, opaque-format, polyglot (magic bytes)  |
| AST08-002 | done        | binary/oversize files; PNG/JPEG/GIF with matching magic → info. Overlaps loader `SCAN-006/007` by design.                                                           |
| AST08-003 | done        | low-confidence heuristic                                                                                                                                            |
| AST08-004 | done        | reviewer-directed phrases; reassuring comment within 2 lines above a dangerous call                                                                                 |
| AST08-005 | partial     | emitted as one info finding per skill **only when** files were not analyzed. A full completeness report needs an output-layer change (not a rule).                  |
| AST08-006 | done        | docs/manifests; code files are reported as AST09-004. Evidence is redacted.                                                                                         |
| AST09-001 | done, gated | fires only when the manifest already has some governance key (`risk_tier`, `scan_status`, `signature`, `content_hash`, `changelog`), so minimal skills stay clean   |
| AST09-002 | partial     | `scan_status` pass without scanner/version/date; non-ISO date. No staleness check (rules are clock-free).                                                           |
| AST09-003 | done        | history/audit/log clearing, auto-approve, suppress logging                                                                                                          |
| AST09-004 | done        | vendor regexes + entropy-gated generic assignments in code files                                                                                                    |
| AST09-005 | not a rule  | inventory/SARIF output belongs to the reporter layer                                                                                                                |
| AST10-001 | done        | network/shell strength, `deny_write`, `risk_tier`, version across SKILL.md frontmatter, `skill.json`, `manifest.json`, `package.json`                               |
| AST10-002 | not done    | diff mode is CLI work, not a rule                                                                                                                                   |
| AST10-003 | done        | only when ≥2 manifests exist (single-manifest `allowed-tools` is normal)                                                                                            |
| AST10-004 | done        | `.claude/`, `.cursor/`, `.openclaw/`/`SOUL.md` in body/text files vs `platforms`                                                                                    |
| AST10-005 | by design   | all rules are manifest-dialect independent                                                                                                                          |
| AST10-006 | done        | gated on `permissions`/`signature`/`content_hash`; hash and signature shape checks (medium), missing fields/signature/deny list (info/low). Hash is not recomputed. |

AST08 and AST09 remain **not statically detectable** as categories: these rules are adjacent hygiene checks only. A clean result means "no static findings", not "safe".
