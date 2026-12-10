# Changelog

`sesamy/capsule-publisher` is released by pushing a `vX.Y.Z` git tag, which Packagist picks up.

## 2.0.0

Not tagged yet: `v2.0.0` is tagged at release.

The publisher writes DCA v1 pages, wire-identical to `@sesamy/capsule-server` 1.0. See the README's "Migrating the WordPress plugin from 1.x".

### Breaking changes

- Pages are DCA v1 (`dca-data` and `dca-sealed-content` script carriers), not DCA 0.10 (`dca-manifest`).
- `PublisherConfig` takes `origin`, `signingKeyPem`, `signingKid`, `issuers`, `periodKeySecret` and `periodMinutes`. `domain`, `rotationSecret`, `rotationIntervalHours`, `issuerJwksResolver`, `vendorId` and its URL helpers are gone.
- `IssuerConfig` takes `issuerName`, `keyId`, `publicKeyPem` and optional request `limits`; the algorithm is read from the key. `unlockUrl`, `jwksUri`, `algorithm`, `contentNames` and `scopes` are gone.
- `ContentItem` takes `name`, `value`, `contentType` and `accessGroups`; `RenderOptions` takes `resourceId`, `data` and `items`; `RenderResult` carries `dcaData`, `sealedContent` and `markup`.
- `createShareLinkToken(ShareLinkOptions)` is replaced by `createShareGrant(ShareGrantOptions)`, which mints a `dca-share+jwt` recipient grant.
- `Dca\Rotation`, `Dca\Wrap`, `Dca\Jwt`, `Crypto\Random` and `ShareLinkOptions` are removed.
- `IssuerJwksResolver` reports algorithms as `ecdh-p256` and `rsa-oaep`.
- `phpseclib/phpseclib` is no longer a dependency: RSA-OAEP-SHA-256 runs on ext-openssl.

### Added

- Period keys from the canonical chain-key construction over `periodKeySecret`, the same on every node.
- Per-issuer request limits, checked on every render.

## 1.0.0

The DCA 0.10 publisher (tag `v1.0.0`).
