# Specification

Capsule is Sesamy's implementation of [Delegated Content Access (DCA) v1](https://github.com/publishlab/delegated-content-access).
The publisher encrypts an article once, an issuer decides who gets the keys, and
the content is decrypted in the reader's browser or on your server.

This page explains the format as Capsule writes and reads it. The DCA
specification is the authority on every detail.

> **Still on 0.10?** Pages from `@sesamy/capsule-server` 0.x use an older format.
> See the [0.10 documentation](https://github.com/sesamyab/capsule/tree/%40sesamy/capsule-server%400.13.1/apps/demo/docs).
> `@sesamy/capsule` reads both.

## Roles

| Role | What it does | Keys it holds |
| --- | --- | --- |
| **Publisher** | Encrypts the locked parts of an article, seals the keys to each issuer and signs the page. Usually your CMS. | ES256 signing key, period key secret |
| **Issuer** | Checks the signature, decides whether the reader has access and returns the keys. For example Sesamy. | ECDH P-256 or RSA private key |
| **Client** | Sends the sealed keys to the issuer and decrypts the content. Runs in the browser or on your server. | None of its own |

## How an Article Is Unlocked

1. The publisher encrypts each locked item with a new content key.
2. It seals that key to each issuer's public key. If the item has an access
   group, it also wraps the content key under the group's period keys, and seals
   the period keys to the issuer.
3. It signs the article's id, origin and metadata as a `resourceJWT`.
4. The client sends the `resourceJWT` and the sealed keys to the issuer, with
   the reader's credentials.
5. The issuer verifies the signature, decides access, opens the sealed keys and
   returns them.
6. The client decrypts the content.

The issuer never receives the content. When the browser unlocks an article, it
asks the issuer itself and your server takes no part. When your server unlocks
it, your server knows which reader opened which article.

## What a Page Carries

A page holds two JSON script elements, and a placeholder for each locked item:

```html
<script type="application/json" class="dca-data">{"version":"1", ...}</script>
<script type="application/json" class="dca-sealed-content">[{"contentName":"bodytext","content":"..."}]</script>

<div data-dca-content-name="bodytext">Teaser or paywall</div>
```

### dca-data

```json
{
  "version": "1",
  "resource": {
    "renderId": "2IHBysXluNNbDQNyBrJ7jw",
    "origin": "https://www.acme-news.example",
    "issuedAt": "2026-12-19T12:36:30.502Z",
    "resourceId": "article-123",
    "data": { "entitlementScopes": ["sid:acme-plus-monthly"] }
  },
  "resourceJWT": "eyJhbGciOiJFUzI1NiIs...",
  "contentData": [
    {
      "contentName": "bodytext",
      "contentType": "text/html",
      "keys": [
        { "accessGroup": "sid:acme-plus-monthly", "period": "261219T1200", "key": "..." },
        { "accessGroup": "sid:acme-plus-monthly", "period": "261219T1300", "key": "..." }
      ]
    }
  ],
  "issuerData": [
    {
      "issuerName": "sesamy",
      "keyId": "enc-1",
      "sealed": {
        "contentKeys": [{ "contentName": "bodytext", "key": "..." }],
        "periodKeys": [
          { "accessGroup": "sid:acme-plus-monthly", "period": "261219T1200", "key": "..." },
          { "accessGroup": "sid:acme-plus-monthly", "period": "261219T1300", "key": "..." }
        ]
      }
    }
  ]
}
```

| Member | Meaning |
| --- | --- |
| `resource` | What the article is. The same values are signed in `resourceJWT`. |
| `resourceJWT` | ES256 signature over `resource`. The `kid` header names the publisher's key. |
| `contentData` | One entry per locked item. `keys` holds its content key, wrapped under each period key. |
| `issuerData` | One entry per issuer, with the keys sealed to that issuer's public key. |

The page carries no unlock URL. The client takes it from its own configuration,
so a page can't send a reader's credentials to another server.

## Two Kinds of Keys

| Key | Opens | Use it for |
| --- | --- | --- |
| **Content key** | One item in one article | Single purchases, metered reading, share links |
| **Period key** | Every item in an access group, for one period | Subscriptions |

A period lasts 60 minutes by default. A page carries keys for the current period
and the next, so a reader is not locked out when the period changes. A browser
that holds a period key opens the next article in the group without asking the
issuer again.

When a subscription ends, the issuer stops returning keys. Period keys the
reader already has stop working for new pages when their period is over.

## Unlock Request and Response

The client sends:

```json
{
  "version": "1",
  "issuerName": "sesamy",
  "resourceJWT": "eyJhbGciOiJFUzI1NiIs...",
  "keyId": "enc-1",
  "sealed": {
    "contentKeys": [{ "contentName": "bodytext", "key": "..." }],
    "periodKeys": [{ "accessGroup": "sid:acme-plus-monthly", "period": "261219T1200", "key": "..." }]
  }
}
```

The issuer answers with the keys the reader may use:

```json
{
  "keys": {
    "contentKeys": [{ "contentName": "bodytext", "key": "..." }],
    "periodKeys": [{ "accessGroup": "sid:acme-plus-monthly", "period": "261219T1200", "key": "..." }]
  }
}
```

A reader without access gets `401` and `{"error": "denied"}`.

## Share Links

A share link opens chosen items of one article without a subscription, until it
expires. The publisher signs a grant, a `dca-share+jwt`, with the same key as its
pages:

```json
{
  "publisher": "https://www.acme-news.example",
  "sub": "article-123",
  "contentNames": ["bodytext"],
  "iat": 1797683790,
  "exp": 1798288590,
  "jti": "YRRQ0QCSC_TPhm3bv08jXg"
}
```

The client presents it to the issuer as `Authorization: Bearer`. The issuer
returns content keys for the listed items, never period keys. Anyone who has the
link can use it until it expires.

## Security

- **Signed pages.** The issuer trusts only what the publisher signed. A reader
  can't change which article, pass or paywall a page names.
- **Bound to the site.** The origin is signed, so a page copied to another site
  is refused.
- **Issuers are separate.** Each issuer gets its own sealed keys, and can't open
  another issuer's.
- **No shared secret.** The period key secret stays with the publisher.

Capsule keeps locked text away from readers without access. It is not copy
protection: a reader who has unlocked an article can copy it.
