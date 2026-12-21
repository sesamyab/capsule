# Capsule

Sesamy's libraries for locking articles with encryption. Your server encrypts each article as it renders it, an issuer such as Sesamy decides who gets the keys, and the article is decrypted in the reader's browser or on your server.

Capsule follows [Delegated Content Access (DCA) v1](https://github.com/publishlab/delegated-content-access).

## Packages

| Package | What it does |
| --- | --- |
| [`@sesamy/capsule-server`](./packages/capsule-server) | Encrypts articles in Node.js, Cloudflare Workers and other JavaScript servers |
| [`@sesamy/capsule`](./packages/capsule-client) | Unlocks articles in the browser or on a server |
| [`sesamy/capsule-publisher`](./packages/capsule-publisher-php) | Encrypts articles in PHP, mainly for WordPress plugins |

DCA v1 is published on npm under the `next` tag:

```bash
npm install @sesamy/capsule-server@next @sesamy/capsule@next
```

## Quick Start

Encrypt the article on your server:

```typescript
import { createDcaPublisher } from "@sesamy/capsule-server";

const publisher = await createDcaPublisher({
  origin: "https://www.acme-news.example",
  signingKeyPem: process.env.PUBLISHER_SIGNING_KEY!,
  signingKid: process.env.PUBLISHER_SIGNING_KID!,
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
  items: [{ name: "bodytext", value: "<p>The full article...</p>" }],
});
// Put `markup` in the page, with <div data-dca-content-name="bodytext"></div>
```

Unlock it in the browser:

```typescript
import { DcaClient } from "@sesamy/capsule";

const client = new DcaClient({
  unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
});
client.renderToPage(await client.processPage());
```

Sites that use Sesamy JS don't need the browser code. Sesamy JS includes it.

## Documentation

| Guide | Contents |
| --- | --- |
| [Specification](./apps/demo/docs/01-spec.md) | What a page carries, and how an article is unlocked |
| [Server](./apps/demo/docs/03-server.md) | Keys, configuration, share links, moving from 0.x |
| [Client](./apps/demo/docs/02-client.md) | Unlocking in the browser |
| [Unlock on the server](./apps/demo/docs/08-server-unlock.md) | Next.js on Vercel, Cloudflare Workers, AWS Lambda |
| [Ads API](./apps/demo/docs/07-ads-api.md) | Ads in locked articles |
| [Glossary](./apps/demo/docs/04-glossary.md) | The words used here |

Pages from `@sesamy/capsule-server` 0.x use an older format. `@sesamy/capsule` reads both. See the [0.10 documentation](https://github.com/sesamyab/capsule/tree/%40sesamy/capsule-server%400.13.1/apps/demo/docs).

## Demos

| App | Shows |
| --- | --- |
| [apps/demo](./apps/demo) | Next.js: unlocking in the browser and on the server, share links, ads |
| [apps/demo-worker](./apps/demo-worker) | A Cloudflare Worker that encrypts and unlocks |
| [apps/demo-astro](./apps/demo-astro) | Astro, unlocking in the browser |
| [apps/demo-issuer](./apps/demo-issuer) | The issuer the demos share, built on the DCA reference issuer |

## Development

Requires Node.js 22 and pnpm 9.

```bash
pnpm install
pnpm client build && pnpm js-server build   # the demos use the built packages
pnpm dev                                    # Next.js demo
pnpm worker dev                             # Worker demo, see its README for keys
```

```bash
pnpm build   # build everything
pnpm test    # run the JavaScript tests
pnpm lint
```

The PHP package is tested with `composer test`.

## Releasing

Add a changeset with `pnpm changeset`. When it reaches `main`, a release pull request is opened, and merging that publishes to npm. The PHP package is released with a `vX.Y.Z` tag.

## License

MIT
