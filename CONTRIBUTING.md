# Contributing

1. Use Node 22 (`nvm use`) and pnpm 11 (`corepack enable`).
2. `pnpm install`
3. Before opening a PR: `pnpm lint && pnpm typecheck && pnpm test && pnpm build`
4. Add a changeset for user-facing changes: `pnpm changeset`.
5. Layout: `src/core` (engine), `src/rules` (detections), `src/reporters` (output),
   `test/fixtures/{safe,malicious}` (sample skills; malicious ones must stay inert).

Pin any new GitHub Action to a full commit SHA with a version comment.
