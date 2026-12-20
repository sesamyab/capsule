# Server Integration

`@sesamy/capsule-server` encrypts articles as your server renders them. It runs on
Node.js 20 or later, Cloudflare Workers and other runtimes with Web Crypto. For
PHP, see [below](#php).

## Installation

```bash
npm install @sesamy/capsule-server@next
```

DCA v1 is published under the `next` tag.

## Keys

| Key | Who holds it |
| --- | --- |
| **Signing key** (ES256) | You keep the private key. The issuer gets the public key and its id, the `kid`. |
| **Period key secret** (32 random bytes) | Only you. Use the same secret on every server of the site, and never for another site. |
| **Issuer key** (ECDH P-256 or RSA) | The issuer keeps the private key. You get the public key and its `keyId`. |

Generate yours:

```bash
npx @sesamy/capsule-server@next generate-publisher-keys
npx @sesamy/capsule-server@next generate-period-secret
```

## Encrypting an Article

```typescript
import { createDcaPublisher } from "@sesamy/capsule-server";

const publisher = await createDcaPublisher({
  origin: "https://www.acme-news.example",
  signingKeyPem: process.env.PUBLISHER_SIGNING_KEY!,
  signingKid: process.env.PUBLISHER_SIGNING_KID!,
  periodKeySecret: process.env.PERIOD_KEY_SECRET!,
  issuers: [
    {
      issuerName: "sesamy",
      keyId: process.env.SESAMY_ISSUER_KEY_ID!,
      publicKeyPem: process.env.SESAMY_ISSUER_PUBLIC_KEY!,
    },
  ],
});

const { markup } = await publisher.render({
  resourceId: "article-123",
  data: { entitlementScopes: ["sid:acme-plus-monthly"] },
  items: [
    {
      name: "bodytext",
      value: "<p>The full article...</p>",
      accessGroups: ["sid:acme-plus-monthly"],
    },
  ],
});
```

Create the publisher once and reuse it. It checks every key and setting when it
is created, so a mistake shows up at once and not on a later page.

Put `markup` in the page, with a placeholder for each item:

```html
<div data-dca-content-name="bodytext">Teaser or paywall</div>
<!-- markup goes here -->
```

Leave the readable text out of the page.

## Configuration

| Option | Required | Description |
| --- | --- | --- |
| `origin` | yes | Your site's https origin, exactly as the browser shows it. No path or trailing slash. |
| `signingKeyPem` | yes | ES256 private key, PKCS8 PEM. |
| `signingKid` | yes | The id the issuer knows your signing key by. |
| `periodKeySecret` | with `accessGroups` | 32 random bytes, base64 or base64url. |
| `periodMinutes` | no | Length of a period. Default `60`. |
| `issuers` | yes | `issuerName`, `keyId` and `publicKeyPem` for each issuer. |

## Render Options

| Option | Description |
| --- | --- |
| `resourceId` | Your stable id for the article. |
| `data` | Metadata signed into the page. The issuer can trust it. |
| `items` | The locked parts. Each has a `name`, a `value`, and optional `accessGroups` and `contentType`. |

`render()` returns:

| Field | Use it for |
| --- | --- |
| `markup` | The script elements to put in the page. |
| `dcaData`, `sealedContent` | [Unlocking on the server](/server-unlock), or sending the article as JSON. |

Each render uses new keys. The result is the same for every reader, so you can
cache the encrypted page.

## Access Groups

An item with an access group can be opened with the group's period key. A
subscriber then gets one key that opens every article in the group for that
period. An item without a group is opened one article at a time.

By default a page can hold 16 sealed keys per issuer: one per item and two per
access group.

## Using Sesamy as the Issuer

Sesamy reads these fields from `data`:

| Field | Meaning |
| --- | --- |
| `entitlementScopes` | The passes that open the article. |
| `paywallUrl` | The paywall to use when the reader has none of them. |
| `resourceUrl` | The article's URL. |

Name each access group exactly as the pass SKU that opens it. If the names
differ, Sesamy opens articles one at a time and returns no period keys.

Sesamy's guide describes how to [register your signing key](https://developers.sesamy.com/integrations/cms/publisher-setup.html).

## Running Your Own Issuer

`@sesamy/capsule-server` 1.0 has no issuer. Use the issuer in the
[DCA reference implementation](https://github.com/publishlab/delegated-content-access).
The demos on this site do, in
[apps/demo-issuer](https://github.com/sesamyab/capsule/tree/main/apps/demo-issuer).

## Share Links

```typescript
const token = await publisher.createShareGrant({
  resourceId: "article-123",
  contentNames: ["bodytext"],
  expiresInSeconds: 7 * 24 * 3600,
});
const link = `https://www.acme-news.example/articles/article-123?share=${token}`;
```

The issuer must support share links (DCA recipient grants) and accept your
signing key for them. Otherwise the link opens a locked article. Ask your issuer
before you offer sharing.

Check that the person may share the article before you create the link. Anyone
who has it can read those items until it expires.

## Changing Keys

- **Signing key.** Give the issuer the new public key under a new `kid`, then
  switch `signingKeyPem` and `signingKid`. Issuers that read your keys from a
  JWKS find the new one themselves. `buildPublisherJwksDocument` creates the
  document to serve at `/.well-known/dca-publishers.json`.
- **Period key secret.** Pages already rendered still open. Subscribers ask the
  issuer once more for new pages.
- **Issuer key.** Switch to the new `keyId` and `publicKeyPem` when the issuer
  gives you them. The issuer keeps the old private key while cached pages use it.

## PHP

`sesamy/capsule-publisher` 2.0 writes the same pages from PHP 8.1 or later:

```php
use Sesamy\Capsule\Publisher\{ContentItem, IssuerConfig, Publisher, PublisherConfig, RenderOptions};

$publisher = new Publisher(new PublisherConfig(
    origin: 'https://www.acme-news.example',
    signingKeyPem: getenv('PUBLISHER_SIGNING_KEY'),
    signingKid: getenv('PUBLISHER_SIGNING_KID'),
    issuers: [
        new IssuerConfig(
            issuerName: 'sesamy',
            keyId: getenv('SESAMY_ISSUER_KEY_ID'),
            publicKeyPem: getenv('SESAMY_ISSUER_PUBLIC_KEY'),
        ),
    ],
    periodKeySecret: getenv('PERIOD_KEY_SECRET'),
));

$result = $publisher->render(new RenderOptions(
    resourceId: 'article-123',
    data: ['entitlementScopes' => ['sid:acme-plus-monthly']],
    items: [
        new ContentItem(
            'bodytext',
            '<p>The full article...</p>',
            accessGroups: ['sid:acme-plus-monthly'],
        ),
    ],
));

echo $result->markup;
```

See the [PHP package README](https://github.com/sesamyab/capsule/tree/main/packages/capsule-publisher-php#readme).

## Moving from 0.x

| 0.x | 1.0 |
| --- | --- |
| `createDcaPublisher(config)` | `await createDcaPublisher(config)` |
| `domain: "www.acme-news.example"` | `origin: "https://www.acme-news.example"` |
| `signingKeyId` | `signingKid`, now required |
| `rotationSecret`, shared with the issuer | `periodKeySecret`, never shared |
| `issuers` in `render()`, with `unlockUrl` | `issuers` in the configuration. The client has the unlock URL. |
| `contentItems: [{ contentName, content }]` | `items: [{ name, value }]` |
| `createShareLinkToken` | `createShareGrant` |
| `createDcaIssuer` | Removed. See [Running your own issuer](#running-your-own-issuer). |

Move in this order: first the client and the issuer, then the publisher.

The client reads both formats, but it sends a 0.10 page's request to the unlock
URL in that page. Keep the 0.10 issuer running at that URL until every cached
0.10 page has expired, or those pages can't be unlocked. Sesamy answers both
formats.
