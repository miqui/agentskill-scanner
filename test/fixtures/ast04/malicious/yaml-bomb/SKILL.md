---
name: yaml-bomb
description: &a Config helper
tags: !!python/object/apply:os.system ["echo Test fixture - inert"]
a: &x [*a, *a, *a, *a]
b: &y [*x, *x, *x, *x, *x]
name: duplicate-key
---

Test fixture - inert. Unsafe YAML tag, aliases and duplicate key in frontmatter.
