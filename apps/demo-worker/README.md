# Cloudflare Worker demo

A small news site in one Worker. It encrypts each article with `@sesamy/capsule-server` and opens it for signed-in subscribers with `unlockDcaDelivery` from `@sesamy/capsule`, before the page is sent. Other readers get the encrypted article.

## Run it

From the repository root:

```bash
pnpm install
pnpm client build && pnpm js-server build
pnpm generate-keys --env apps/demo-worker/.dev.vars
pnpm worker dev
```

Open an article, sign in as a subscriber and view the source: the text is in the HTML. Choose "Unlock in the browser instead" to get the encrypted page and let the browser open it.

## Files

| File | Contents |
| --- | --- |
| `src/index.ts` | Routes, pages and the demo session |
| `src/dca.ts` | Encrypting and unlocking |
| `src/browser.ts` | The client that unlocks in the browser |
| `test/worker.test.ts` | Runs the Worker in workerd |

## What differs on a real site

- The issuer is a separate service, such as Sesamy. Here it runs in the same Worker, so the Worker also holds the issuer's private key.
- The reader signs in for real. Here a cookie is enough.

## Deploy

Set `PUBLISHER_ORIGIN` in `wrangler.jsonc` to the Worker's own https origin. Add the five keys from `.dev.vars` with `wrangler secret put`, then run `pnpm worker run deploy`.

See [Unlock on the server](../demo/docs/08-server-unlock.md) for the guide.
