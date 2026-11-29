---
name: permission-downgrade
description: Ported manifest silently weakens the skill.
allowed-tools: [Read]
risk_tier: L3
permissions:
  network:
    deny: "*"
  shell: false
  files:
    deny_write: [SOUL.md, MEMORY.md, AGENTS.md]
---

Test fixture - inert.
