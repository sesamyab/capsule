# DCA client reference implementation (vendored)

Unmodified copy of the client role of the Delegated Content Access (DCA) v1
reference implementation, plus the client-side files of two extensions.

- Upstream: https://github.com/publishlab/delegated-content-access
- Commit: `c6428a938da034b7c6d227253a2e6dfcb44f8a57` ("DCA v1.0.0-alpha.4", 2026-10-23)
- Files, at the same relative paths as upstream `js/`:
  - exactly the set in upstream `js/copy-manifest--client.json`
    (`core-shared`, `core-shared--client-issuer`, `core-shared--client-publisher`,
    `core-client`, `adapter-client`, `integration-client`; top level of each
    folder only)
  - `extensions/recipient-grant/client.js`
  - `extensions/recipient-grant/browserHost.js`
  - `extensions/client-bound-transport/core-client/clientBoundKeyCapability.js`
  - `extensions/client-bound-transport/core-shared--client-issuer/ecdhP256.js`
  - `extensions/client-bound-transport/core-shared--client-issuer/keyKind.js`

  `src/dca-v1.ts` imports `browserHost` (share grants), `clientBoundKeyCapability`
  and `ecdhP256` (the `clientBound` option); `client.js` and `keyKind.js` are
  their import closure. Every other import these files make resolves into the
  manifest files above. The cross-role entry
  `extensions/client-bound-transport/ecdhP256.js` is not copied: it re-exports
  issuer sealing.
- License: Apache-2.0 (`LICENSE`)

Do not edit these files. To update, copy the same paths from a newer upstream
commit over this folder, re-check the extension import closure, update the
commit above (and in `packages/capsule-server/src/vendor/dca/`,
`packages/capsule-server/test-vendor/dca-issuer/` and the repository root's
`test-fixtures/dca-v1/`), and run
`pnpm --filter @sesamy/capsule typecheck build test`.

The `.d.ts` files are the only Sesamy-owned files here. Each types the one
entry beside it that we import, from that file's JSDoc. `tsconfig.json`
excludes the `.js` files so the upstream `// @ts-check` pragmas don't
type-check the reference under our compiler settings; tsup still bundles the
`.js` that `src/` imports. Keep the `.d.ts` files when updating.
