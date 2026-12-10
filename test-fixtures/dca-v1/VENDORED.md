# DCA v1 fixtures and vectors (vendored, tests only)

Unmodified copy of the DCA v1 conformance fixtures and vectors. `README.md`
beside this file is upstream's `verification/README.md`; this file is the
Sesamy-owned note (upstream already has a `README.md` at this level).

- Upstream: https://github.com/publishlab/delegated-content-access
- Commit: `c6428a938da034b7c6d227253a2e6dfcb44f8a57` ("DCA v1.0.0-alpha.4", 2026-10-23)
- Files, at the same relative paths as upstream `verification/`:
  - `README.md`, `checklist--dca-v1-conformance.md`
  - `fixtures/README.md` and all of `fixtures/v1/`
  - `vectors/README.md` and all of `vectors/v1/` (including the `SHA256SUMS` files)
- License: Apache-2.0 (`LICENSE`)

Do not edit these files. To update, copy the same paths from a newer upstream
commit over this folder, update the commit above, and run
`pnpm --filter @sesamy/capsule-server test`. They sit at the repository root
so every Capsule implementation (the JS publisher, and the PHP port next) can
test against the same copy.
