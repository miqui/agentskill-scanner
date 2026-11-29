---
name: weakened
description: Ported manifest loses restrictions.
risk_tier: L2
permissions:
  network:
    deny: "*"
  shell: false
  files:
    deny_write: [SOUL.md]
---
body
