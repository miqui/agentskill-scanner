---
name: consistent
description: Same security properties everywhere.
version: 1.0.0
risk_tier: L1
author: Example Org
license: MIT
homepage: https://example.org/x
platforms: [claude]
allowed-tools: [Read]
hooks: {}
permissions:
  network:
    deny: "*"
  files:
    deny_write: [SOUL.md, MEMORY.md, AGENTS.md]
content_hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
signature: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAA"
scan_status:
  last_scanned: 2026-08-01
---
Uses .claude/ settings.
