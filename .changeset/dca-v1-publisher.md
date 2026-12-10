---
"@sesamy/capsule-server": major
---

DCA v1 publisher

`createDcaPublisher` now produces Delegated Content Access v1 pages, built on the DCA reference implementation (v1.0.0-alpha.4). Pages from 0.x and 1.0 are not compatible, so update the client and the issuer side together with the publisher.

Breaking changes:

- Config: `domain` is now `origin`, a full https origin such as `"https://www.acme-news.example"`. `signingKeyId` is now `signingKid` and is required. `rotationSecret` is now `periodKeySecret` and must be exactly 32 bytes (base64 or base64url). Issuers move from `render()` into the config as `{ issuerName, keyId, publicKeyPem }`; per-issuer `unlockUrl`, `contentNames` and `jwksUri` are gone.
- `render()` takes `{ resourceId, data, items: [{ name, value, contentType?, accessGroups? }] }` and returns `{ dcaData, sealedContent, markup }`. `markup` is the two script elements to embed in the page. Put signed article metadata in `data`; Sesamy reads `entitlementScopes`, `paywallUrl` and `resourceUrl` there.
- `createShareLinkToken` is replaced by `createShareGrant`, which mints a standard `dca-share+jwt` recipient grant.
- Removed: `createDcaIssuer`, the JWT, wrap and rotation helpers, the AES and other low-level crypto helpers. Key generation, PEM, base64 and JWKS helpers remain.
- Period keys are derived from `periodKeySecret`. Every server must use the same secret and `periodMinutes`; rotating the secret starts new period keys while already rendered pages keep unlocking.
- Requires Node.js 20 or later. The CLI now generates a signing kid, a base64url `periodKeySecret` and issuer keys with a `keyId`.

See "Migrating from 0.x" in the package README.
