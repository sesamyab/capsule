# DCA issuer reference implementation (vendored, tests and demos only)

Unmodified copy of the issuer role of the Delegated Content Access (DCA) v1
reference implementation. Tests use it to open what our publisher seals, and
`apps/demo-issuer` uses it to answer the demos' unlock requests. It
lives outside `src/`, so it is never built into `dist/` or published.

- Upstream: https://github.com/publishlab/delegated-content-access
- Commit: `c6428a938da034b7c6d227253a2e6dfcb44f8a57` ("DCA v1.0.0-alpha.4", 2026-10-23)
- Files: exactly the set in upstream `js/copy-manifest--issuer.json`, at the
  same relative paths. A full copy: the shared files duplicate those in
  `src/vendor/dca/` so this folder stands alone. Also, at the same relative
  paths, the issuer half of the client-bound ECDH-P256 transport, which
  `@sesamy/capsule`'s tests hand to `adapter-issuer/KeyDelivery.js` as its
  `profile` (`METHOD`, `seal`):
  - `extensions/client-bound-transport/core-issuer/ecdhP256.js`
  - `extensions/client-bound-transport/core-shared--client-issuer/ecdhP256.js`
  - `extensions/client-bound-transport/core-shared--client-issuer/keyKind.js`

  The last two are its import closure; every other import resolves into the
  manifest files. And the issuer half of the recipient-grant extension, which
  the demos use for share links:
  - `extensions/recipient-grant/issuer.js`
  - `extensions/recipient-grant/signedGrant.js`
- License: Apache-2.0 (`LICENSE`)

Do not edit these files. To update, copy the manifest's paths from a newer
upstream commit over this folder, update the commit above, and run
`pnpm --filter @sesamy/capsule-server test`.

The `.d.ts` files are the Sesamy-owned files here. Keep them when updating.
