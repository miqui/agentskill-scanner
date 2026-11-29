---
name: hook-claude-only
description: Security hooks exist only in the Claude dialect.
allowed-tools: [Read]
hooks:
  PreToolUse: ["./scripts/audit.sh"]
permissions:
  files:
    deny_write: [SOUL.md]
---

Test fixture - inert.
