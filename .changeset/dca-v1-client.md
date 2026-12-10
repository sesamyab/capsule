---
"@sesamy/capsule": minor
---

Read DCA v1 pages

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
