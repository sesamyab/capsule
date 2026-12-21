# Astro demo

Articles encrypted with `@sesamy/capsule-server` in Astro and unlocked in the browser with `@sesamy/capsule`.

From the repository root:

```bash
pnpm install
pnpm client build && pnpm js-server build
pnpm --filter @sesamy/demo-astro dev
```

In development the demo creates its own keys. In production, set the variables that `pnpm generate-keys` prints.

`src/lib/encryption.ts` encrypts the articles. `src/pages/api/unlock.ts` is the demo's issuer. On a real site the issuer is a separate service, such as Sesamy.
