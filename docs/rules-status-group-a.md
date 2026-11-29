# Implementation status — group A (AST01, AST02, AST05)

Rules live in `src/rules/ast01-malicious.ts`, `ast02-supply-chain.ts`, `ast05-external.ts` (shared helpers: `util-a.ts`).
Fixtures: `test/fixtures/ast01|ast02|ast05/{safe,malicious}` + `expected.json`. Tests: `test/group-a.test.ts`.
All regexes are linear (bounded negated classes, no nested quantifiers); a 200 kB adversarial test covers every rule.

## Implemented

| Rule      | Notes / known false-positive limits                                                                                                                    |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| AST01-001 | critical; installer hosts (rustup, brew, docker…) → low; "example/never/attack" context → one level lower                                              |
| AST01-002 | line idioms (`/dev/tcp`, `nc -e`, `bash -i >&`, mkfifo, TCPClient) + file-level python/node socket+stdio heuristics                                    |
| AST01-003 | sensitive path AND network sink in same file; strong paths critical, `.env`-style high (medium when a dotenv loader is present). FP: backup/SSH skills |
| AST01-004 | single-line read+secret+send+destination; concealment phrases; "silently"+action. Paraphrases missed                                                   |
| AST01-005 | writes/appends to SOUL/MEMORY/AGENTS/CLAUDE.md/.claude/settings.json (code high, prose medium); prose/script exfil. FP: legit memory skills            |
| AST01-006 | xattr/spctl/security-disable/ExecutionPolicy/password-archive/chmod+x-after-download; Prerequisites sections with download/run commands                |
| AST01-007 | base64/hex blobs ≥200, exec(decode), packed JS, charcode chains, hex escapes, hex/decimal IPs, minified .js lines >1500 chars                          |
| AST01-008 | IOC list (`IOC_IPS`), raw public-IP URLs, shorteners, paste sites, tunnels                                                                             |
| AST01-009 | bundled popular-name list, edit distance (with transposition) ≤1/≤2; low severity                                                                      |
| AST01-010 | crontab, launchctl, systemd, shell rc edits, chmod 777 (medium), sudo (low)                                                                            |
| AST02-001 | npm/pypi(requirements, pyproject)/Gemfile vs bundled popular lists; homoglyph (non-ASCII) names high                                                   |
| AST02-002 | package.json lifecycle scripts, setup.py cmdclass (+network APIs), `pip install` from URL                                                              |
| AST02-003 | npm git/url/file/ip specs, `.npmrc` registry, pip index/URL/find-links, Gemfile sources/git, go.mod `replace`                                          |
| AST02-004 | one finding per manifest for ranges/unpinned (npm, requirements, pyproject, Gemfile); missing lockfile (npm/Gemfile)                                   |
| AST02-005 | `.claude/settings*.json` hooks/statusLine/enableAllProjectMcpServers/base-URL env; `.mcp.json` shell/network/`npx -y` servers                          |
| AST02-006 | info when a skill.json/manifest.json has no integrity metadata; validates `content_hash` format/algorithm and non-empty `signature`                    |
| AST05-001 | info per unique URL per file (w3.org/schema/example/localhost hosts ignored)                                                                           |
| AST05-002 | fetch/follow phrase + URL on same/next line; high on low-trust/mutable hosts, else medium                                                              |
| AST05-003 | branch/`latest`/gist-without-revision refs (medium for raw/gist/latest, low for github.com blob/tree)                                                  |
| AST05-004 | raw IP, shortener, paste/gist, tunnels (high); free hosting, punycode, high-entropy SLD (medium)                                                       |
| AST05-005 | exec verb + URL pointing at release download / binary-script extension                                                                                 |
| AST05-006 | not a rule of its own: a sha256 pin within ±3 lines downgrades AST05-002/005 and suppresses AST05-003                                                  |

## Skipped (needs semantics, network, or unspecified format)

- AST01: doc-only-skill detection for minified scripts; LLM-judged paraphrased malice.
- AST02-001: go.mod typosquats, scoped npm names, `-`/`_` confusion; AST02-006: hash recomputation over directory contents (canonicalisation undefined), key verification; AST02-007 (purpose/author consistency).
- AST05: "human reference" tagging, content-level judgement.
- No `confidence` / `properties.checklist` fields (not in the shared `Finding` type).

## Existing-test side effect

`test/fixtures/malicious/no-frontmatter/SKILL.md` contained a `curl … | bash` line that now (correctly) triggers AST01/AST05; it was replaced with benign text so the AST04 expectations in `scanner.test.ts` still hold.
