# Glossary

The words used in Capsule and Delegated Content Access (DCA) v1.

## Access group

A name that ties articles together, such as a subscription. One period key opens
every item in the group. With Sesamy as the issuer, the name is the pass SKU.

## Client

The part that sends the sealed keys to the issuer and decrypts the content. It
runs in the browser or on your server.

## Content item

A locked part of an article, such as `bodytext`. Each has its own content key. A
page can have several.

## Content key

The random key that encrypts one content item. It is new for every render and
opens nothing else.

## DCA

Delegated Content Access, the open specification Capsule follows. *Delegated*
because the publisher leaves the decision about access to an issuer.

## Grant

See [share grant](#share-grant).

## Issuer

The service that decides who may read. It opens the sealed keys and returns them
to readers with access. Sesamy is an issuer.

## Issuer key

The issuer's key pair, ECDH P-256 or RSA. The publisher seals keys to the public
half. Its id is the `keyId`.

## Origin

Your site's address, such as `https://www.acme-news.example`. It is signed into
every page.

## Period

A length of time, 60 minutes by default. Its name is its start in UTC:
`261219T1200` is 19 December 2026 at 12:00.

## Period key

A key that opens every item in an access group for one period. The issuer gives
it to subscribers.

## Period key secret

The 32 random bytes that period keys are derived from. It never leaves the
publisher.

## Publisher

The site that owns the article. It encrypts the content and signs the page.

## resourceJWT

The publisher's signature over the article's id, origin and metadata. The issuer
checks it before it opens any keys.

## Seal

To encrypt a key with an issuer's public key, so that only that issuer can open
it.

## Share grant

A signed token that opens chosen items of one article until it expires. It
travels in a share link.

## Signing key

The publisher's ES256 key pair. It signs pages and share grants. Its id is the
`kid`.

## Wrap

To encrypt one key with another. Content keys are wrapped under period keys.
