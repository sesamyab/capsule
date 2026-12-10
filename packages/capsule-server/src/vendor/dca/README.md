# DCA publisher reference implementation (vendored)

Unmodified copy of the publisher role of the Delegated Content Access (DCA) v1
reference implementation, plus the publisher-side files of two extensions.

- Upstream: https://github.com/publishlab/delegated-content-access
- Commit: `c6428a938da034b7c6d227253a2e6dfcb44f8a57` ("DCA v1.0.0-alpha.4", 2026-10-23)
- Files, at the same relative paths as upstream `js/`:
  - exactly the set in upstream `js/copy-manifest--publisher.json`
    (`core-shared`, `core-shared--client-publisher`, `core-shared--publisher-issuer`,
    `core-publisher`, `adapter-publisher`, `integration-publisher`; top level of
    each folder only, so `core-publisher/testing/` is not copied)
  - `extensions/chain-keys/core-publisher/periodKeySupplyFor.js`
  - `extensions/chain-keys/core-shared--publisher-issuer/periodFamilyGeneration.js`
  - `extensions/chain-keys/core-shared/chainKeyConstruction.js`
  - `extensions/recipient-grant/signedGrant.js`

  These are the extension files `src/dca-publisher.ts` imports
  (`periodKeySupplyFor`, `periodFamilyGeneration`, `signedGrant`) and their
  import closure (`chainKeyConstruction`); every other import they make
  resolves into the manifest files above.
  `extensions/chain-keys/referenceProfile.js` is not copied: it imports the
  client and issuer cores.
- License: Apache-2.0 (`LICENSE`)

Do not edit these files. To update, copy the same paths from a newer upstream
commit over this folder, re-check the extension import closure, update the
commit above (and in `test-vendor/dca-issuer/` and the repository root's
`test-fixtures/dca-v1/`),
and run `pnpm --filter @sesamy/capsule-server typecheck build test`.

The `.d.ts` files are the only Sesamy-owned files here. Each types the one
entry beside it that we import, from that file's JSDoc. `tsconfig.json`
excludes the `.js` files so the upstream `// @ts-check` pragmas don't
type-check the reference under our compiler settings; tsup still bundles the
`.js` that `src/` imports. Keep the `.d.ts` files when updating.
