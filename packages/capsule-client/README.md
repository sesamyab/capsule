# @sesamy/capsule

Browser-side **DCA (Delegated Content Access)** client — parse encrypted pages, call issuer unlock endpoints, and decrypt content.

It reads both page forms:

- **DCA v1** pages, as `@sesamy/capsule-server` 1.0 renders them: a `<script class="dca-data">` carrier and a `<script class="dca-sealed-content">` carrier. These are read with the [DCA reference client](https://github.com/publishlab/delegated-content-access) (v1.0.0-alpha.4), vendored unchanged.
- **0.10** pages, as `@sesamy/capsule-server` 0.x renders them: a `<script class="dca-manifest">` carrier.

`processPage` detects the form for each root it reads, so one client serves both while publishers migrate. The step-by-step methods (`parsePage`, `unlock`, `decrypt`, `decryptAll`, `unlockWithShareToken`, `parseJsonResponse`) read 0.10 pages only.

## Installation

```bash
npm install @sesamy/capsule
# or
pnpm add @sesamy/capsule
```

## Quick Start

The simplest integration — auto-detects the issuer and share token, then decrypts and renders:

```typescript
import { DcaClient, hasDcaContent } from "@sesamy/capsule";

if (hasDcaContent()) {
  const client = new DcaClient();
  const content = await client.processPage();
  client.renderToPage(content);
}
```

### DCA v1 pages

A v1 page does not say where to unlock it, so give the client each issuer's unlock endpoint. It must be an absolute `https` URL; an `http` URL is refused:

```typescript
const client = new DcaClient({
  unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
});
const content = await client.processPage();
client.renderToPage(content);
```

One root holds one v1 article: a root with two `dca-data` carriers is refused. With the default `root` (`document`), `processPage` therefore needs a document with a single v1 article. On a page with several articles, pass each article element as `root`, to `processPage` and to `renderToPage`:

```typescript
for (const article of document.querySelectorAll("article[publisher-content-id]")) {
  const content = await client.processPage({ root: article });
  client.renderToPage(content, article);
}
```

`processPage` opens what keys the client already holds, sends one unlock request to the issuer for the rest, and, when there is a share token, presents it for whatever is still locked (see [Share links on v1 pages](#share-links-on-v1-pages)). It resolves with every item opened or rejects:

- If the unlock request threw, it rejects with that same error, so an `unlockFn` can attach the issuer's paywall details to it.
- If items are still locked otherwise (the issuer answered but withheld some keys, or a share grant was refused), it rejects with an `Error` whose `code` is `"dca_not_delivered"`. Its `details` say what is missing and what the issuer reported; when a share-grant request failed, that error is also its `cause`.

```typescript
try {
  client.renderToPage(await client.processPage({ root }), root);
} catch (err) {
  if (err.code === "dca_not_delivered") {
    // err.details.missing: content names still locked
    // err.details.unlock: { status, accepted, notDelivered, issues, errors }, or { skipped }
    // err.details.grant: { status, body } for a refused grant, or { error } for a failed request
  }
}
```

`notDelivered` lists the access groups the issuer withheld, as `{ accessGroup, reason: "denied" | "unavailable" }`, when the issuer reports them. The same error is reported in the `dca:error` event, at stage `decrypt`.

With no `issuerName` option, the client asks the first issuer in the page's `issuerData` that has an `unlockUrls` entry, and otherwise the first issuer listed.

#### Testing under jsdom

The reference client tells a wrong key from other failures with `instanceof DOMException`. jsdom replaces the global `DOMException`, while Node's WebCrypto throws Node's own, so under a jsdom test environment a wrong key fails the page instead of falling back to the issuer. Restore Node's `DOMException` in such a setup, as `src/__tests__/dca-v1.test.ts` does. Browsers are not affected.

### Unlock on a server (v1)

`unlockDcaDelivery` unlocks v1 content without a DOM, for example in a server component or a Cloudflare Worker. It takes what `publisher.render()` in `@sesamy/capsule-server` returns:

```typescript
import { unlockDcaDelivery } from "@sesamy/capsule";

const { dcaData, sealedContent, markup } = await publisher.render(article);
let html: string;
try {
  const content = await unlockDcaDelivery(
    { dcaData, sealedContent },
    {
      publisherOrigin: "https://www.acme-news.example",
      unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
      unlockFn: async (url, request) => {
        const res = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${readerToken}` },
          body: JSON.stringify(request),
        });
        if (!res.ok) throw new Error(`Unlock failed: ${res.status}`);
        return res.json();
      },
    },
  );
  html = content.bodytext;
} catch (error) {
  console.error("Could not unlock on the server:", error);
  html = markup; // still encrypted; the browser can try
}
```

- It resolves with every item opened, or rejects with the error `unlockFn` threw, or with a `"dca_not_delivered"` error, as `processPage` does.
- It keeps no keys between calls. Don't use one `DcaClient` for several readers on a server: it can keep period keys, which open other articles in the same access group.
- The result is readable content for one reader. Never store it in a shared cache.
- Set `publisherOrigin` from your own configuration. Content signed for another origin is refused with a `"dca_origin_mismatch"` error.
- It returns text only. An item that is not UTF-8 text, such as an image, is refused with a `"dca_not_text"` error.
- Share links are not handled; leave those pages to the browser.

Sesamy takes the request inside its own envelope. Use `https://api2.sesamy.com/content/unlock` as the unlock URL, the reader's access token as `Authorization: Bearer`, and this body:

```typescript
body: JSON.stringify({ delivery: "dca", vendorId: "acme", request }),
```

See [Unlock on the server](../../apps/demo/docs/08-server-unlock.md) for Next.js on Vercel, Cloudflare Workers and AWS Lambda.

### Step-by-Step (0.10 pages)

For more control, use the individual methods:

```typescript
import { DcaClient } from "@sesamy/capsule";

const client = new DcaClient();

// Parse the DCA manifest from the current page
const page = client.parsePage();

// Unlock via an issuer
const keys = await client.unlock(page, "sesamy");

// Decrypt a specific content item
const html = await client.decrypt(page, "bodytext", keys);

// Inject into the DOM
document.querySelector('[data-dca-content-name="bodytext"]')!.innerHTML = html;
```

### Decrypt All Content (0.10 pages)

```typescript
const page = client.parsePage();
const keys = await client.unlock(page, "sesamy");
const decrypted = await client.decryptAll(page, keys);

for (const [contentName, html] of Object.entries(decrypted)) {
  document.querySelector(`[data-dca-content-name="${contentName}"]`)!.innerHTML = html;
}
```

### Share Links (0.10 pages)

```typescript
import { parseShareToken } from "@sesamy/capsule";

// Standalone function — reads ?share= from current URL
const shareToken = parseShareToken();

// Or via the static method
const shareToken = DcaClient.getShareTokenFromUrl();

if (shareToken) {
  const keys = await client.unlockWithShareToken(page, "sesamy", shareToken);
  const html = await client.decrypt(page, "bodytext", keys);
}
```

### JSON API (non-DOM, 0.10 pages)

```typescript
const res = await fetch("/api/article/123");
const json = await res.json();

const page = client.parseJsonResponse(json);
const keys = await client.unlock(page, "sesamy");
const content = await client.decrypt(page, "bodytext", keys);
```

## API Reference

### `new DcaClient(options?)`

| Option | Type | Default | Description |
| ------ | ---- | ------- | ----------- |
| `fetch` | `typeof fetch` | `globalThis.fetch` | Custom fetch function (e.g. for adding auth headers) |
| `unlockFn` | `(url, body) => Promise<DcaUnlockResponse>` | — | Custom unlock function (replaces fetch-based unlock). Must throw on a refused unlock. On v1 pages `body` is the v1 unlock request and the resolved value is the issuer's v1 JSON response. |
| `unlockUrls` | `Record<string, string>` | `{}` | v1 pages: each issuer's unlock endpoint (absolute `https`), by issuer name. A v1 page carries none, so without an entry the unlock fails. |
| `shareFetch` | `typeof fetch` | `globalThis.fetch` | v1 pages: the fetch used only to present a share grant. See [Share links on v1 pages](#share-links-on-v1-pages). |
| `wrapKeyCache` | `DcaWrapKeyCache \| false` | see [Key retention](#key-retention) | Key retention across pages. Pass `false` to disable, or supply a custom cache. |
| `clientBound` | `boolean` | `false` | Client-bound transport: RSA-OAEP on 0.10 pages, ECDH P-256 on v1 pages |
| `rsaKeySize` | `2048 \| 4096` | `2048` | RSA key size for client-bound transport (0.10 pages only) |
| `keyDbName` | `string` | `"dca-keys"` | IndexedDB database name for the RSA key pair (0.10 pages only) |

### `client.parsePage(root?)`

Parses the DCA manifest from the DOM. Looks for a single `<script class="dca-manifest">` element.

```typescript
const page = client.parsePage(); // defaults to document
const page = client.parsePage(someElement); // scoped parse
```

Returns a `DcaParsedPage` used by other methods.

### `client.parseJsonResponse(json)`

Parses a JSON API response into a `DcaParsedPage`.

```typescript
const page = client.parseJsonResponse(apiResponse);
```

### `client.unlock(page, issuerName, additionalBody?)`

Calls the issuer's unlock endpoint and returns keys.

| Param | Type | Description |
| ----- | ---- | ----------- |
| `page` | `DcaParsedPage` | Parsed page data |
| `issuerName` | `string` | Which issuer to call |
| `additionalBody` | `Record<string, unknown>` | Extra fields in the request body (e.g. auth tokens) |

```typescript
const keys = await client.unlock(page, "sesamy", {
  authorization: "Bearer " + userToken,
});
```

### `client.unlockWithShareToken(page, issuerName, shareToken, additionalBody?)`

Calls the unlock endpoint with a share token attached.

### `client.decrypt(page, contentName, unlockResponse)`

Decrypts a single content item using the keys from `unlock()`.

Handles both delivery modes automatically:
- **direct** — decrypts with the returned contentKey
- **wrapKey** — unwraps the contentKey from `manifest.content[name].wrappedContentKey` first, then decrypts

Also handles client-bound transport (RSA-OAEP unwrapping) and caches wrapKeys when a `wrapKeyCache` is configured (enabled by default).

### `client.decryptAll(page, unlockResponse)`

Decrypts all content items in the unlock response.

```typescript
const all = await client.decryptAll(page, keys);
// { bodytext: "<p>...</p>", sidebar: "<aside>...</aside>" }
```

### `client.processPage(options?)`

Convenience method: parse → unlock → decryptAll in one call. Auto-detects the issuer (first key in `manifest.issuers` on 0.10 pages, the first entry of `issuerData` on v1 pages) and share token (from `?share=` URL parameter). Reads `root` as a v1 page when it contains a `<script class="dca-data">`, otherwise as a 0.10 page.

```typescript
const content = await client.processPage();

// With explicit options
const content = await client.processPage({
  issuerName: "sesamy",          // override auto-detected issuer
  shareToken: null,              // skip share token detection
  root: someElement,             // scope DOM parsing
  additionalBody: { auth: "…" }, // extra fields for unlock request
});
```

### `client.renderToPage(content, root?)`

Injects decrypted content into the DOM. Finds elements with matching `data-dca-content-name` attributes within `root` and sets their `innerHTML`. Returns the set of content names that were rendered. This placement convention is the same for v1 and 0.10 pages: the page carries one placeholder per item, `<div data-dca-content-name="bodytext">…teaser…</div>`, next to the publisher's script carriers. Ad markers (`data-dca-ad`) in the placed content are reported in the `dca:rendered` event either way.

```typescript
const content = await client.processPage();
const rendered = client.renderToPage(content);
// rendered: Set { "bodytext", "sidebar" }
```

### `DcaClient.hasDcaContent(root?)`

Static method. Returns `true` if the page contains a `<script class="dca-data">` (v1) or `<script class="dca-manifest">` (0.10) element. Also available as a standalone import:

```typescript
import { hasDcaContent } from "@sesamy/capsule";

if (hasDcaContent()) { /* page has DCA content */ }
```

### `DcaClient.getShareTokenFromUrl(paramName?)`

Static method. Extracts a share token from the current URL query params.

```typescript
const token = DcaClient.getShareTokenFromUrl(); // reads ?share=...
const token = DcaClient.getShareTokenFromUrl("token"); // reads ?token=...
```

Returns `null` in non-browser environments or when the param is absent.

### `client.getPublicKey()`

Returns the client's RSA-OAEP public key as base64url-encoded SPKI. Generates and persists a key pair to IndexedDB on first call. Only needed when `clientBound: true`.

### `client.hasKeyPair()`

Checks if an RSA key pair already exists in IndexedDB.

## Key Retention

On **v1 pages** the client keeps the period keys the issuer returns, so the next article in the same access group and period opens without an unlock request:

| `wrapKeyCache` | v1 period keys |
| -------------- | -------------- |
| omitted | kept in `localStorage` under `dca.periodKeys.*`, across page loads (in memory when `clientBound: true`, because client-bound keys are non-extractable handles). If the stored keys cannot be read back, the client clears them and, failing that, keeps keys in memory for that call: storage never fails an unlock. |
| `false` | not kept between `processPage` calls: every call sends an unlock request. Use this when every unlock must reach the issuer, for example to evaluate access policy or count reads. |
| a custom `DcaWrapKeyCache` | kept in memory for the life of the `DcaClient`. A `DcaWrapKeyCache` cannot hold v1 keys; it applies to 0.10 pages only. |

On **0.10 pages**, `wrapKeyCache` keeps wrapKeys as described below.

### Wrap Key Cache (0.10 pages)

When the issuer returns wrapKeys (instead of direct contentKeys), the client caches them so the next page navigation can decrypt without another unlock call. An IndexedDB-backed cache is enabled by default.

```typescript
// Default: IndexedDB cache, no configuration needed
const client = new DcaClient();

// Custom cache (e.g. sessionStorage)
const cache: DcaWrapKeyCache = {
  async get(key) { return sessionStorage.getItem(key); },
  async set(key, value) { sessionStorage.setItem(key, value); },
};
const client = new DcaClient({ wrapKeyCache: cache });

// Disable caching
const client = new DcaClient({ wrapKeyCache: false });
```

Cache keys use the format `dca:wk:{scope}:{kid}` — scoped by `scope` and rotation version (`kid`), so wrapKeys from one unlock are reusable across every article in the same scope and rotation.

## Share Links on v1 Pages

A v1 share link carries a recipient grant (a `dca-share+jwt` token from `createShareGrant` in `@sesamy/capsule-server`). The client finds it as before: the `shareToken` option, else the `?share=` query parameter.

After the ordinary unlock, the client presents the grant for the items that are still locked, as `Authorization: Bearer <token>` to the same issuer endpoint from `unlockUrls`, without credentials. The grant asks for item keys only, never period keys. Issuer and endpoint come from your configuration, never from the token.

The grant request goes through `shareFetch`, never `fetch` or `unlockFn`: a host fetch that adds the reader's own `Authorization` header would replace the grant.

```typescript
const client = new DcaClient({
  unlockFn,                         // authenticated unlock for subscribers
  unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
  shareFetch: globalThis.fetch,     // the default
});
```

## Client-Bound Transport

On **v1 pages**, `clientBound: true` selects the DCA client-bound ECDH P-256 transport: the client makes one ECDH P-256 key pair per `DcaClient` (private key non-extractable, held in memory) and offers its public key with each unlock request. The issuer must support client-bound delivery; the client refuses keys sent in the clear. `rsaKeySize` and `keyDbName` do not apply.

On **0.10 pages**, when `clientBound: true`, the client generates an RSA-OAEP key pair stored in IndexedDB (private key is non-extractable). Keys returned by the issuer are wrapped with the client's public key, ensuring they can only be decrypted on the same device.

```typescript
const client = new DcaClient({
  clientBound: true,
  rsaKeySize: 2048,
});
```

## Request Format

On v1 pages the unlock request is the DCA v1 request (`version`, `issuerName`, `resourceJWT`, `keyId`, `sealed`, and `clientPublicKey` when client-bound), with `additionalBody` merged over it.

On 0.10 pages the unlock request sends `resourceJWT` and `keys` (copied verbatim from `manifest.issuers[issuerName].keys`). Each entry carries a `scope` field that is AAD-bound — the issuer uses it directly for access scope resolution.

## Types

```typescript
import type {
  DcaClientOptions,
  DcaParsedPage,
  DcaWrapKeyCache,
  DcaManifest,
  DcaUnlockResponse,
  DcaProcessPageOptions,
} from "@sesamy/capsule";
```
