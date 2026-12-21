# @sesamy/capsule

## 0.14.0-next.1

### Minor Changes

- [#51](https://github.com/sesamyab/capsule/pull/51) [`a360cd7`](https://github.com/sesamyab/capsule/commit/a360cd76648e57f745a60b1b502cbf9d7a20019f) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Unlock DCA v1 content without a DOM

  `unlockDcaDelivery` unlocks the `dcaData` and `sealedContent` from `publisher.render()` and returns the readable content, so a server or an edge worker can unlock an article for a signed-in reader. Until now v1 content could only be read from a page in the browser.

  You send the unlock request yourself in `unlockFn`, with the reader's credentials. The function keeps no keys between calls, so one reader's keys are never used for another.

## 0.14.0-next.0

### Minor Changes

- [#46](https://github.com/sesamyab/capsule/pull/46) [`32c2e7a`](https://github.com/sesamyab/capsule/commit/32c2e7a68995e4cbc84b1a9fc23a7f4a23f8d0c9) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Read DCA v1 pages

  `DcaClient` now reads Delegated Content Access v1 pages, as `@sesamy/capsule-server` 1.0 renders them, and still reads 0.10 pages. `processPage` detects the form for each root: a `<script class="dca-data">` carrier is read as v1, built on the DCA reference client (v1.0.0-alpha.4), and anything else as 0.10, unchanged. `hasDcaContent` and `observe` recognise both. `renderToPage` places content into `[data-dca-content-name]` elements within the root for both forms, and the `dca:rendered`, `dca:locked` and `dca:error` events are the same.

  To read v1 pages:

  - Set `unlockUrls`, each issuer's unlock endpoint by issuer name. A v1 page no longer carries one.
  - On a page with several articles, pass each article element as `root`; one root holds one v1 article.
  - `unlockFn` and `fetch` carry the v1 request, with `additionalBody` merged over it. A refused unlock still rejects `processPage` with the error your `unlockFn` threw.
  - When items stay locked without such an error (keys withheld by the issuer, a refused share grant), `processPage` rejects with an `Error` whose `code` is `"dca_not_delivered"` and whose `details` carry the missing names and what the issuer reported.
  - With no `issuerName` option, the first issuer in the page that has an `unlockUrls` entry is asked. Unlock URLs must be `https`.
  - Share links carry a recipient grant (`createShareGrant`). After the ordinary unlock, the client presents it as `Authorization: Bearer <token>` for the items still locked, through the new `shareFetch` option (default `globalThis.fetch`), never `fetch` or `unlockFn`.
  - `wrapKeyCache` sets v1 period-key retention: omitted keeps them in `localStorage`, `false` keeps none between `processPage` calls, and a custom cache applies to 0.10 pages only (v1 keys then stay in memory). `clientBound: true` selects client-bound ECDH P-256 on v1 pages; `rsaKeySize` applies to 0.10 pages only.

  The step-by-step methods (`parsePage`, `unlock`, `decrypt`, `decryptAll`) still read 0.10 pages only. The bundle is larger, since it includes the reference client.

  Requires Node.js 20 or later when imported outside a browser (for example during server-side rendering): the reference client reads `globalThis.crypto` as it loads.

## 0.13.0

### Minor Changes

- [#41](https://github.com/sesamyab/capsule/pull/41) [`07e75e0`](https://github.com/sesamyab/capsule/commit/07e75e071737de7fd1d113bb2eeedc9e0ff0a274) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Add ad-contract lifecycle to the client: `dca:rendered` / `dca:locked` / `dca:error` DOM events (with a monotonic per-`contentId` `emission` counter) emitted from content placement, the paywall path, and decrypt failures, plus a `window.dcaAds` replay global (`subscribe`, `whenRendered`) so a publisher ad adapter can bind ad demand to locked-content placement without racing it.

## 0.12.0

### Minor Changes

- [#30](https://github.com/sesamyab/capsule/pull/30) [`e5901ea`](https://github.com/sesamyab/capsule/commit/e5901eab0b84b93a01ce4ed69549f189724a569c) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Rename DCA protocol terms for clarity and standards alignment; simplify wire format structure (wire format version: `"0.10"`).

  ## What changed

  **Crypto vocabulary — unified on `wrap`/`unwrap`.** Previously "seal" was used inconsistently: for both public-key-to-issuer encryption (HPKE-style) and for symmetric key wrapping. Standardised on WebCrypto's `wrap`/`unwrap` verbs throughout, so one word covers all key-encrypting-another-key operations regardless of algorithm.

  - `seal()` / `unseal()` → `wrap()` / `unwrap()`
  - `sealEcdhP256` / `unsealEcdhP256` → `wrapEcdhP256` / `unwrapEcdhP256`
  - `DcaSealAlgorithm` → `DcaWrapAlgorithm`

  **Time-based naming removed — rotation is a policy, not a protocol primitive.** The key identifier is just a version tag; rotation cadence is the publisher's choice, not baked into the spec.

  - `periodKey` / `periodKeys` → `wrapKey` / `wrapKeys`
  - `periodSecret` → `rotationSecret`
  - `periodDurationHours` → `rotationIntervalHours`
  - `bucket` / `t` → `kid` (JOSE-standard key identifier)
  - `deriveDcaPeriodKey` → `deriveWrapKey`
  - `formatTimeBucket` → `formatTimeKid`
  - `getCurrentTimeBuckets` → `getCurrentRotationVersions`

  **OAuth-aligned access control.** The access-tier concept is OAuth's "scope," nothing new.

  - `keyName` / `keyNames` → `scope` / `scopes`
  - `grantedKeyNames` → `grantedScopes`

  **Manifest structure — one content entry per item.** Previously three top-level maps (`contentSealData`, `sealedContentKeys`, `sealedContent`) had to be cross-referenced by `contentName` to understand a single item. Merged into a single `content` map keyed by `contentName`, with per-item `contentType` / `iv` / `aad` / `ciphertext` / `wrappedContentKey` fields.

  - `DcaData` → `DcaManifest`
  - `<script class="dca-data">` → `<script class="dca-manifest">`
  - `<template class="dca-sealed-content">` → **removed** (ciphertext now lives inline inside `manifest.content[name].ciphertext`)
  - `contentSealData` + `sealedContentKeys` + `sealedContent` → merged into `content`
  - `issuerData` → `issuers`
  - `contentEncryptionKeys` (as a field) → `keys`
  - `DcaRenderResult.html.dcaDataScript` + `.sealedContentTemplate` → single `.manifestScript`

  **Delivery modes renamed.** Describe what the issuer sends, not the mechanism name.

  - `deliveryMode: "contentKey"` → `"direct"`
  - `deliveryMode: "periodKey"` → `"wrapKey"`

  **AEAD field names aligned with WebCrypto.**

  - `nonce` → `iv`

  **Client:**

  - `periodKeyCache` option → `wrapKeyCache`
  - `DcaPeriodKeyCache` type → `DcaWrapKeyCache`
  - Cache key format `dca:pk:{keyName}:{timeBucket}` → `dca:wk:{scope}:{kid}`
  - Default IndexedDB name `dca-period-keys` → `dca-wrap-keys`
  - Default wrapKey caching is on — pass `wrapKeyCache: false` to disable.

  ## Why

  The v2 vocabulary leaked implementation details (time buckets, "sealing") into the protocol surface. v1 names describe what things _are_ (a scope, a wrap key, a manifest) rather than how they happen to be implemented. The structural merge removes a foot-gun where readers had to cross-reference three maps to understand a single content item.

  ## Migration

  This is a breaking wire-format change. Re-render all DCA content with the new `@sesamy/capsule-server` and re-deploy clients with the new `@sesamy/capsule`. Mixed versions will not interoperate.

  The wire format version is set to `"0.10"` since the library is still pre-1.0.

## 0.11.0

### Minor Changes

- [#28](https://github.com/sesamyab/capsule/pull/28) [`21315f2`](https://github.com/sesamyab/capsule/commit/21315f22c95a3db88ff43a20a502ca8eb3ad74fa) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Remove the renderId from keys

## 0.10.0

### Minor Changes

- [#26](https://github.com/sesamyab/capsule/pull/26) [`04e7054`](https://github.com/sesamyab/capsule/commit/04e7054ca1a324e389edd5213db4efa82eb06c23) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Update the format for unlocking content

## 0.9.0

### Minor Changes

- [#24](https://github.com/sesamyab/capsule/pull/24) [`899511b`](https://github.com/sesamyab/capsule/commit/899511bb3c27affca2e3f4fb5d89edccf1525994) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Validate entitlements before unlocking

## 0.8.0

### Minor Changes

- [#22](https://github.com/sesamyab/capsule/pull/22) [`26d976d`](https://github.com/sesamyab/capsule/commit/26d976d2a602b0f0bf609ca6647e557d6fdf0104) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Remove fallback code

## 0.7.0

### Minor Changes

- [#20](https://github.com/sesamyab/capsule/pull/20) [`a4c19b0`](https://github.com/sesamyab/capsule/commit/a4c19b03956ecdb87fbd0eb061714fc334c0a59a) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Add breaking changes for v0.7

## 0.6.0

### Minor Changes

- [#18](https://github.com/sesamyab/capsule/pull/18) [`a20563f`](https://github.com/sesamyab/capsule/commit/a20563fb103220c7203961e1c0ae39fa3ba5033c) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Expose functions

## 0.5.0

### Minor Changes

- [#15](https://github.com/sesamyab/capsule/pull/15) [`bad8a50`](https://github.com/sesamyab/capsule/commit/bad8a500043507bcae13a0bceb6c3c72528fbcdc) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Use content names for tiers

- [#10](https://github.com/sesamyab/capsule/pull/10) [`dcb405c`](https://github.com/sesamyab/capsule/commit/dcb405c42dd5c6543e3a6e11e1dbf0774886b21c) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Update the unlocking

- [#16](https://github.com/sesamyab/capsule/pull/16) [`e676237`](https://github.com/sesamyab/capsule/commit/e676237cb17c83938ebd3652f54782fd992902b8) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Add v2 version

## 0.4.0

### Minor Changes

- [#6](https://github.com/sesamyab/capsule/pull/6) [`cfc41ee`](https://github.com/sesamyab/capsule/commit/cfc41ee5ccbc01606b93f82b297a14e131bca4c1) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Export public keys

## 0.3.0

### Minor Changes

- [#4](https://github.com/sesamyab/capsule/pull/4) [`a3d1807`](https://github.com/sesamyab/capsule/commit/a3d1807429b8470cabc65f8639ed33d8b87ddaac) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Add support for share links

## 0.2.0

### Minor Changes

- [#2](https://github.com/sesamyab/capsule/pull/2) [`c20fefb`](https://github.com/sesamyab/capsule/commit/c20fefb5623056b8210fc7fdc53ca55253911413) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Add a capsule-server

### Patch Changes

- [#1](https://github.com/sesamyab/capsule/pull/1) [`952ff4e`](https://github.com/sesamyab/capsule/commit/952ff4eb49eb3ea5a2ce796ca618919b17125b23) Thanks [@markusahlstrand](https://github.com/markusahlstrand)! - Update readme
