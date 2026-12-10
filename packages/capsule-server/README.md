# @sesamy/capsule-server

Server-side publisher for [Delegated Content Access (DCA) v1](https://github.com/publishlab/delegated-content-access).
Your CMS calls it while rendering an article: it encrypts the premium parts of
the page, seals their keys for the issuers you work with (such as Sesamy), and
signs the page's resource claims. The reader's browser later asks an issuer to
unlock the page; the issuer decides whether the reader has access and returns
the keys.

The library wraps the DCA reference implementation (v1.0.0-alpha.4), vendored
unchanged in this package. It never talks to the network.

## Installation

```bash
npm install @sesamy/capsule-server
# or
pnpm add @sesamy/capsule-server
```

## Runtime requirements

- Node.js 20 or later, Cloudflare Workers, or a modern browser runtime.
- Web Crypto (`globalThis.crypto`) and the global `CryptoKey`. The package has
  no `node:*` imports and no runtime dependencies.

## Quick start

```typescript
import { createDcaPublisher } from "@sesamy/capsule-server";

const publisher = createDcaPublisher({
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
    data: {
        entitlementScopes: ["sid:acme-plus-monthly"],
        paywallUrl: "https://www.acme-news.example/subscribe",
        resourceUrl: "https://www.acme-news.example/articles/article-123",
    },
    items: [
        { name: "bodytext", value: "<p>The full article…</p>", accessGroups: ["premium"] },
    ],
});

// Put `markup` in the page; the DCA client finds it there.
```

Create the publisher once per process and reuse it. Keys are imported on the
first `render` or `createShareGrant` call.

## Configuration

| Option | Required | Description |
| --- | --- | --- |
| `origin` | yes | The canonical https origin of your site, exactly as the browser reports it: `https://www.acme-news.example`. No path, no trailing slash. It is signed into every page. |
| `signingKeyPem` | yes | Your ES256 (ECDSA P-256) private key, PKCS8 PEM. Signs every page and share grant. |
| `signingKid` | yes | The key id issuers know your signing key by. It becomes the `kid` header of every signed token. |
| `periodKeySecret` | when any item uses `accessGroups` | 32 random bytes, base64 or base64url. See [Period keys](#period-keys). |
| `periodMinutes` | no | Period length in minutes. Default `60`. Must divide 1440 and be at least 5. |
| `issuers` | yes | The issuers you work with. See [Issuers](#issuers). |

Errors in the shape of the options (a missing origin, a bad `periodMinutes`, a
secret that is not 32 bytes) throw from `createDcaPublisher`. Key errors (a PEM
that does not import) and a non-canonical origin reject the first `render` or
`createShareGrant` call.

## Rendering a page

```typescript
const { dcaData, sealedContent, markup } = await publisher.render({
    resourceId: "article-123",
    data: { entitlementScopes: ["sid:acme-plus-monthly"] },
    items: [
        { name: "bodytext", value: "<p>The full article…</p>", accessGroups: ["premium"] },
        { name: "factbox", value: "<p>Key figures…</p>" },
        { name: "scores", value: new TextEncoder().encode('{"home":2}'), contentType: "application/json" },
    ],
});
```

- `resourceId` is your stable id for the article.
- `items` are the protected parts of the page. Each has a `name` (its
  `contentName`, unique on the page), a `value` (a string, encoded as UTF-8, or
  bytes), an optional `contentType` (default `text/html`), and optional
  `accessGroups`.
- `data` is signed into the page unchanged. It must be a plain JSON object.

Every render draws a fresh render id and fresh content keys, so the same
article rendered twice produces different ciphertext. Cache the rendered page,
not the inputs.

### Data conventions for Sesamy

Sesamy's issuer reads these members of `data`. Anything else is passed through.

| Member | Type | Meaning |
| --- | --- | --- |
| `entitlementScopes` | `string[]` | The passes that open this article, for example `["sid:acme-plus-monthly"]`. |
| `paywallUrl` | `string` | The paywall that applies when the reader has no entitlement. |
| `resourceUrl` | `string` | The canonical URL of the article. |

Because `data` is signed, a reader cannot change which passes or paywall apply
to an article.

### Embedding the markup

`markup` is two inert JSON script elements:

```html
<script type="application/json" class="dca-data">{"version":"1",…}</script>
<script type="application/json" class="dca-sealed-content">[{"contentName":"bodytext","content":"…"}]</script>
```

Place both in the page's HTML as they are. The JSON is escaped so it cannot
close the script element. Leave the plaintext of protected items out of the
page.

## Period keys

An item with `accessGroups` also has its content key wrapped under a period
key for each group: one for the current period and one for the next. An
issuer that grants a reader the `premium` period key lets that reader's
browser open every `premium` item rendered in that period, on any page,
without asking again. Items without `accessGroups` are opened one by one with
their content keys.

Period keys are derived from `periodKeySecret` with the canonical construction
of the DCA chain-key profile. What that means for you:

- **The secret stays on the publisher.** Issuers never see it. They only
  receive period keys, sealed to their own key, inside each page.
- **Every node must have the same secret and the same `periodMinutes`.**
  Then every server and every render produce the same period key for the same
  group and period, which is what lets a reader reuse it across pages. Nodes
  with different secrets produce pages that do not share period keys.
- **Rotating the secret starts a new generation.** Pages rendered after the
  change use new period keys. Pages already rendered and cached keep the keys
  sealed into them and still unlock; readers need one fresh unlock for new
  pages. Changing `periodMinutes` has the same effect.
- Guard the secret like a private key: anyone holding it can derive every
  period key of your site.

Generate one with `npx @sesamy/capsule-server generate-period-secret`.

## Issuers

Each entry in `issuers` is an issuer you work with:

```typescript
{
    issuerName: "sesamy",          // the name the issuer operates under
    keyId: "enc-2026-12-10",       // the id of the issuer's opening key
    publicKeyPem: "-----BEGIN PUBLIC KEY-----\n…",
    algorithm: "ecdh-p256",        // optional: "ecdh-p256" or "rsa-oaep"
}
```

The issuer gives you its public key PEM and `keyId` out of band, and you give
it your signing public key, your `signingKid` and your `origin`. DCA defines
no discovery for either direction. Supported issuer keys are ECDH P-256 and
RSA-OAEP with at least 2048 bits. The algorithm is detected from the PEM when
you leave it out.

Every issuer receives the content key of every item and the period keys of
every access group on the page. The issuer decides, per reader, which of them
to hand out.

## Share grants

A share grant lets someone read specific items of one article without a
subscription, for a limited time: a gift link or a press preview.

```typescript
const token = await publisher.createShareGrant({
    resourceId: "article-123",
    contentNames: ["bodytext"],
    expiresInSeconds: 7 * 24 * 3600, // or expiresAt: new Date(...)
});
const link = `https://www.acme-news.example/articles/article-123?share=${token}`;
```

The token is a `dca-share+jwt` recipient grant, signed with your signing key
and `signingKid`, with `publisher` set to your `origin`. Optional members are
`notBefore` (a `Date`), `issuingAuthority` (the `iss` claim) and `audience`
(the `aud` claim). An issuer that accepts share grants from you verifies them
with your signing public key.

Only call `createShareGrant` after you have decided the requester may share
this article and these items for this long. Anyone holding the token can read
those items until it expires.

## Rotating the signing key

Issuers select your verification key by the `kid` in each page's header. To
rotate, give the issuer the new public key under a new kid, then switch
`signingKeyPem` and `signingKid`. If your issuer fetches publisher keys from a
JWKS, serve one with `buildPublisherJwksDocument`, listing both keys during
the rotation:

```typescript
import { buildPublisherJwksDocument } from "@sesamy/capsule-server";

const jwks = await buildPublisherJwksDocument([
    { publicKeyPem: process.env.PUBLISHER_PUBLIC_KEY!, kid: process.env.PUBLISHER_SIGNING_KID! },
]);
// Serve at https://www.acme-news.example/.well-known/dca-publishers.json
```

## Generating keys

```bash
# ES256 signing keypair and a kid (publisher)
npx @sesamy/capsule-server generate-publisher-keys

# periodKeySecret: 32 random bytes, base64url (publisher)
npx @sesamy/capsule-server generate-period-secret

# ECDH P-256 keypair and a keyId (issuer side, or for testing)
npx @sesamy/capsule-server generate-issuer-keys

# Publisher keys, kid and period secret as .env lines
npx @sesamy/capsule-server generate-all >> .env.local
```

Add `--json` for machine-readable output.

## Migrating from 0.x

1.0 replaces the pre-standard DCA 0.10 format with DCA v1. Pages rendered by
0.x and 1.0 are not compatible: update the client and the issuer together with
the publisher.

- **Config.** `domain` becomes `origin`, a full https origin
  (`"www.acme-news.example"` becomes `"https://www.acme-news.example"`).
  `signingKeyId` becomes `signingKid` and is required. `rotationSecret` becomes
  `periodKeySecret` (exactly 32 bytes). Issuers move from `render()` into the
  config, each with `issuerName`, `keyId` and `publicKeyPem`; per-issuer
  `unlockUrl`, `contentNames` and `jwksUri` are gone.
- **Render.** `contentItems: [{ contentName, content }]` becomes
  `items: [{ name, value }]`. Put the article's signed metadata in `data` (see
  [Data conventions](#data-conventions-for-sesamy)). The result is
  `{ dcaData, sealedContent, markup }` instead of a manifest.
- **Share links.** `createShareLinkToken` becomes `createShareGrant`, which
  mints a standard `dca-share+jwt` grant.
- **Removed.** The issuer (`createDcaIssuer`) and the low-level JWT, wrap,
  rotation and AES helpers. Issuers use the DCA reference issuer. Key
  generation, PEM, base64 and JWKS helpers remain.
- **Runtime.** Node.js 20 or later.
