---
"@sesamy/capsule-server": major
---

DCA v1 publisher

`createDcaPublisher` now produces Delegated Content Access v1 pages, built on the DCA reference implementation (v1.0.0-alpha.4). Pages from 0.x and 1.0 are not compatible, so update the client and the issuer side together with the publisher.

Breaking changes:

- `createDcaPublisher` is async and checks the whole configuration up front: `const publisher = await createDcaPublisher(config)`.
- Config: `domain` is now `origin`, a full https origin such as `"https://www.acme-news.example"`. `signingKeyId` is now `signingKid` and is required. `rotationSecret` is now `periodKeySecret` and must be exactly 32 bytes (base64 or base64url). Issuers move from `render()` into the config as `{ issuerName, keyId, publicKeyPem, limits? }`; per-issuer `unlockUrl`, `contentNames` and `jwksUri` are gone.
- `render()` takes `{ resourceId, data, items: [{ name, value, contentType?, accessGroups? }] }` and returns `{ dcaData, sealedContent, markup }`. `markup` is the two script elements to embed in the page. Byte values need an explicit `contentType`.
- Put signed article metadata in `data`. Sesamy's issuer support for `entitlementScopes`, `paywallUrl` and `resourceUrl` there is upcoming; the publisher already checks their form when present.
- Each issuer caps the keys one page may seal to it (by default 16: one per item plus two per access group). Raise an issuer's `limits` only to values that issuer accepts.
- `createShareLinkToken` is replaced by `createShareGrant`, which mints a standard `dca-share+jwt` recipient grant.
- Removed: `createDcaIssuer`, the issuer-key JWKS helpers, the private-key import helpers, the JWT, wrap and rotation helpers, and the AES and other low-level crypto helpers. Key generation, PEM, base64 and JWKS fetch helpers remain.
- Period keys are derived from `periodKeySecret` with the `dca-construction-chain-keys` construction (one chain per UTC day). The secret must be unique to the site and the same, with the same `periodMinutes`, on every server; rotating it starts new period keys while already rendered pages keep unlocking.
- Requires Node.js 20 or later. The CLI now generates a signing kid, a base64url `periodKeySecret` and issuer keys with a `keyId`.

See "Migrating from 0.x" in the package README.
