# sesamy/capsule-publisher

A [DCA v1](https://github.com/publishlab/delegated-content-access) publisher for PHP, mainly for WordPress plugins. Its pages are wire-identical to those of [`@sesamy/capsule-server`](../capsule-server) 1.0 (`createDcaPublisher`): the same configuration, the same validation, the same `dca-data` and `dca-sealed-content` markup and the same share grants. Any DCA v1 issuer and reader opens them, including `@sesamy/capsule`; sesamy-js does once a release reads `dca-data` pages (see the migration section).

This is version 2.0.0. Packagist reads versions from git tags: 2.0.0 is published when the `v2.0.0` tag is pushed at release. Until then the latest tag, `v1.0.0`, is the DCA 0.10 publisher. See [CHANGELOG.md](CHANGELOG.md).

## Installation

```bash
composer require sesamy/capsule-publisher:^2.0
```

Requires PHP 8.1 or later with `ext-openssl`, `ext-json` and `ext-hash`. There are no other dependencies.

## Quick example

```php
use Sesamy\Capsule\Publisher\{ContentItem, IssuerConfig, Publisher, PublisherConfig, RenderOptions};

$publisher = new Publisher(new PublisherConfig(
    origin: 'https://www.acme-news.example',
    signingKeyPem: getenv('PUBLISHER_SIGNING_KEY'),    // ES256 (P-256) private key, PEM
    signingKid: getenv('PUBLISHER_SIGNING_KID'),
    issuers: [
        new IssuerConfig(
            issuerName: 'sesamy',
            keyId: getenv('SESAMY_ISSUER_KEY_ID'),
            publicKeyPem: getenv('SESAMY_ISSUER_PUBLIC_KEY'), // ECDH P-256 or RSA, SPKI PEM
        ),
    ],
    periodKeySecret: getenv('PERIOD_KEY_SECRET'),      // 32 random bytes, base64 or base64url
));

$result = $publisher->render(new RenderOptions(
    resourceId: 'article-123',
    data: ['entitlementScopes' => ['sid:acme-plus-monthly']],
    items: [new ContentItem('bodytext', '<p>Premium article body</p>', accessGroups: ['premium'])],
));

echo $result->markup; // <script type="application/json" class="dca-data">…</script> and the dca-sealed-content carrier
```

## API

```php
new Publisher(PublisherConfig $config)                 // every configuration and key error throws PublisherException here
Publisher::render(RenderOptions $options): RenderResult
Publisher::createShareGrant(ShareGrantOptions $options): string

new PublisherConfig(string $origin, string $signingKeyPem, string $signingKid, array $issuers,
                    ?string $periodKeySecret = null, int $periodMinutes = 60)
new IssuerConfig(string $issuerName, string $keyId, string $publicKeyPem, ?array $limits = null)
new RenderOptions(string $resourceId, array|stdClass $data, array $items)
new ContentItem(string $name, string $value, string $contentType = 'text/html', array $accessGroups = [])
RenderResult { array $dcaData; array $sealedContent; string $markup }
new ShareGrantOptions(string $resourceId, array $contentNames, ?int $expiresInSeconds = null,
                      ?DateTimeInterface $expiresAt = null, ?DateTimeInterface $notBefore = null,
                      ?string $issuingAuthority = null, string|array|null $audience = null)

Jwks\PublisherJwks::buildPublisherJwksDocument(array $keys): array    // the publisher's signing-key JWKS
Jwks\IssuerJwksResolver::getActiveIssuerKeys(string $url): array       // [{kid, algorithm, publicKeyPem}], cached
Exceptions\PublisherException
```

Everything under `Dca\`, `Crypto\` and `TestSources` is internal.

### Configuration

- `origin` is the canonical https origin of the site: `https://`, the lowercase host and any port other than 443, with no trailing slash. It is signed into every page, and the issuer compares it with the reader's page origin. IPv6 literals are refused, and there is no http development mode: `http://localhost` is refused too.
- `signingKeyPem` signs every resourceJWT and share grant, under `signingKid`. It is a P-256 private key in PKCS#8 (`BEGIN PRIVATE KEY`) or SEC1 (`BEGIN EC PRIVATE KEY`) PEM; `openssl_pkey_export` writes SEC1 on OpenSSL 1.1. (`@sesamy/capsule-server` takes PKCS#8 only.) Publish its public half with `PublisherJwks` so the issuer can verify it.
- `periodKeySecret` is 32 random bytes, unique to the site and the same on every node that renders for it. It never leaves the publisher. Period keys are derived from it with the canonical chain-key construction of the DCA chain-key profile (one chain per UTC day), so every node derives the same key for an (access group, period). It is required when an item names `accessGroups`. Changing it, or `periodMinutes`, starts a new set of period keys: readers holding old ones ask the issuer again.
- `periodMinutes` divides 1440 and is at least 5 (at most 288 periods a day). A page carries the period key of the current period and the next one.
- Each issuer gets every item's content key and every access group's period keys. Its algorithm is read from its key: ECDH P-256 or RSA-OAEP (2048 bits or more). `limits` (`maxEntries` 16, `maxEntriesPerGroup` 4, `maxBodyBytes` 65536 by default) are the caps the issuer accepts on one unlock request; a render that would exceed them throws.

### Render input

- `contentName` (`ContentItem::$name`) and access groups follow the DCA identifier grammar: a letter, then letters, digits, `_`, `:` or `-`, at most 64 characters. `resourceId` is any non-empty UTF-8 string.
- `ContentItem::$value` is sealed as the bytes given. PHP does not tell text from bytes, so pass text as UTF-8.
- `data` is signed into the resourceJWT. It is an associative array or a `stdClass`. Below the root, a list array is a JSON array and an empty array is `[]`; write an empty object as `new \stdClass()`. The Sesamy issuer reads `entitlementScopes` (a list of non-empty strings), `paywallUrl` and `resourceUrl`, which are checked when present: an https URL whose host and port would make a valid `origin`, with no spaces or control characters (a path, query and fragment are fine).
- JSON strings and integers are spelled as `JSON.stringify` spells them. The decoded values are the same in every case, but the spelling can differ: a float may be written differently (`1.0e+25` for `1e+25`, `-0` for `0`); object members keep PHP's order, where JavaScript puts integer-like keys first in ascending order; and a PHP array that is not a list (`[0 => 'a', 2 => 'b']`, or a list after `unset()`) becomes a JSON object.

### Share grants

`createShareGrant()` mints a `dca-share+jwt` recipient grant (DCA recipient-grant unlock profile) for 1 to 64 items of one resource, signed with the publisher's key and kid. Give exactly one of `expiresInSeconds` and `expiresAt`. The caller must already have decided that this resource and these items may be shared for that long.

## Migrating the WordPress plugin from 1.x

1.x wrote DCA 0.10 pages (`script.dca-manifest`); 2.0 writes DCA v1 pages (`script.dca-data` and `script.dca-sealed-content`). Today's sesamy-js reads only `dca-manifest`. Switch a site to 2.0 only when both are in place:

- a sesamy-js release that reads `dca-data` pages (api-proxy PR 4), and
- the Sesamy issuer answering DCA v1 unlock requests for the site's vendor.

Until then a 2.0 page shows readers the preview only. Once a sesamy-js release reads both formats, sites can move one at a time, and pages cached under 0.10 keep opening.

| 1.x | 2.0 |
| --- | --- |
| `PublisherConfig(domain: publisher_domain(), …)` | `PublisherConfig(origin: …)`: `https://`, the host and any port other than 443, nothing else. There is no http mode for local development |
| `signingKeyId:` (optional) | `signingKid:` (required). Keep the stored `signing_key_id` and signing key: the publisher JWKS document is unchanged, and the key pinned with api-proxy keeps verifying |
| `rotationSecret:` | `periodKeySecret:`. A new per-site secret (`random_bytes(32)`, stored base64url) rather than `rotation_secret`; it is never shared with Sesamy. See the key bundle below |
| `issuerJwksResolver:` on the config, `IssuerConfig(issuerName, unlockUrl, jwksUri, scopes)` per render | `issuers:` on the config: `IssuerConfig('sesamy', $key['kid'], $key['publicKeyPem'])` from `IssuerJwksResolver::getActiveIssuerKeys($jwksUrl)`. The unlock URL is reader configuration, no longer on the page |
| `ContentItem(contentName: $pass_sku, content: $content)` with the pass as the scope | `ContentItem($contentName, $content, accessGroups: ['<access-group>'])`, with the pass in `data.entitlementScopes`. See access groups below |
| `RenderOptions(resourceId, contentItems, issuers, resourceData: ['title' => …, 'url' => …])` | `RenderOptions(resourceId, data: ['entitlementScopes' => [$pass_sku], 'resourceUrl' => $permalink, 'title' => …], items)`. `url` becomes `resourceUrl`, which must be https: on an http site `render()` throws, and readers see only the preview |
| `$result->manifestScript` (one `dca-manifest` script), `$result->manifest`, `jsonString()` | `$result->markup` (the `dca-data` and `dca-sealed-content` scripts), `$result->dcaData`, `$result->sealedContent` |
| `createShareLinkToken(ShareLinkOptions)` | `createShareGrant(ShareGrantOptions)` |
| `Dca\Rotation`, `Dca\Wrap` | removed; the plugin's debug marker that calls `Rotation` goes with them |
| `IssuerJwksResolver` algorithm `ECDH-P256` / `RSA-OAEP` | `ecdh-p256` / `rsa-oaep`; the key's own type decides the envelope |

**The key bundle.** `Service::keys_complete()` treats a bundle with a missing field as corrupt, and `ensure_keys()` then generates a whole new bundle. Adding `period_key_secret` to the fields it checks would therefore replace the signing key on every existing site, and the new key is not the one pinned with api-proxy, so every page fails verification. Add `period_key_secret` to the existing bundle instead: when it is missing, generate only that field and write it back into the same option, keeping every other field. Never regenerate the bundle for a missing `period_key_secret`. Every node of a site must read the same secret.

**Access groups.** An access group names the period keys an issuer grants; readers reuse a period key across every article of its group. The group names are an open contract: they must be the names the Sesamy issuer grants, which are defined with the api-proxy issuer in PR 4. Until then, `'<access-group>'` above is a placeholder, not a rule. Names follow the identifier grammar (a letter, then letters, digits, `_`, `:` or `-`, at most 64 characters), so a pass SKU used as a name must fit it.

**Issuer keys.** A page names one issuer key. 1.x sealed to every active key in the issuer's JWKS, so each of them is a key the issuer opens with. If `getActiveIssuerKeys()` returns more than one, take the first in JWKS order and keep its `kid` as `keyId` while it stays in the list; switch to the new first key only when the issuer retires or removes it. A new issuer key is a new `IssuerConfig` (rebuild the `Publisher`).

What changes in key material, in short: the per-site `periodKeySecret` replaces `rotationSecret`; the signing key and kid stay; the issuer's key is pinned per configuration as `keyId` plus SPKI PEM.

## Tests

```bash
composer test      # PHPUnit, from the repository root
```

- `SealFactoryFixturesTest` replays the upstream Sealer factory records (`test-fixtures/dca-v1/…/seal-factory-*.json`) byte for byte with their clock and random stream, as `@sesamy/capsule-server` does: the signed header and payload, every sealed item and every period-key wrap. The period-key records expect the canonical period keys of a fixed secret in place of their fixed keys.
- `PeriodKeyVectorsTest` checks every case of `test-fixtures/sesamy/period-keys-v1.json`, directly and through the keys sealed to an issuer.
- `UpstreamVectorsTest` replays the upstream chain-key primitive, BIND and envelope vectors, the HTML-carrier script-text case and the spec's wrap-nonce examples.
- `PublisherConfigTest`, `PublisherRenderTest` and `ShareGrantTest` mirror the JS publisher's tests against an independent implementation of the spec in `tests/Helpers/Spec.php`.

The round trip in [interop/](interop/) renders pages and a share grant with PHP and opens them with the JS reference issuer, `@sesamy/capsule`'s `DcaClient` and the reference recipient-grant verifier. It needs `php`, Node and `pnpm install`:

```bash
pnpm --filter @sesamy/capsule exec vitest run --config ../capsule-publisher-php/interop/vitest.config.mjs
```

[.github/workflows/php-ci.yml](../../.github/workflows/php-ci.yml) runs PHPUnit on PHP 8.1 to 8.4 and the round trip on PHP 8.1 and Node 22.

## Releasing

Packagist treats any `vX.Y.Z` tag as a release of `sesamy/capsule-publisher`; the JS packages tag as `@sesamy/capsule-server@x.y.z`, which Packagist ignores. To release 2.0.0, once `composer test` and the PHP CI workflow are green on `main`:

```bash
git tag v2.0.0
git push origin v2.0.0
```

Initial Packagist setup (one-time, manual):

1. Sign in to <https://packagist.org> with the Sesamy GitHub account.
2. "Submit Package" → paste the repo URL `https://github.com/sesamyab/capsule`.
3. Enable the GitHub service hook (Packagist's setup page links the right webhook), so future tags sync without a manual "Update" click.
