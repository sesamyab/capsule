# Client Integration

`@sesamy/capsule` unlocks articles in the browser. To unlock them before the page
is sent, see [Unlock on the server](/server-unlock).

If your site uses Sesamy JS, you don't need this package. Sesamy JS includes it.

## Installation

```bash
npm install @sesamy/capsule@next
```

DCA v1 is published under the `next` tag.

## Quick Start

```typescript
import { DcaClient, hasDcaContent } from "@sesamy/capsule";

if (hasDcaContent()) {
  const client = new DcaClient({
    unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
  });
  const content = await client.processPage();
  client.renderToPage(content);
}
```

`processPage` reads the page, asks the issuer for keys and decrypts every item.
`renderToPage` puts each item in the element with the same name:

```html
<div data-dca-content-name="bodytext">Teaser or paywall</div>
```

## Sending the Reader's Credentials

Use `unlockFn` to send the request yourself. Throw when the issuer refuses:

```typescript
const client = new DcaClient({
  unlockUrls: { sesamy: "https://issuer.example/dca/unlock" },
  unlockFn: async (url, request) => {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify(request),
    });
    if (!response.ok) throw new Error(`Unlock failed: ${response.status}`);
    return response.json();
  },
});
```

## Options

| Option | Default | Description |
| --- | --- | --- |
| `unlockUrls` | `{}` | Each issuer's unlock endpoint, by issuer name. Must be `https`. |
| `unlockFn` | | Sends the unlock request and returns the issuer's JSON. |
| `fetch` | `globalThis.fetch` | Used for the unlock request when there is no `unlockFn`. |
| `shareFetch` | `globalThis.fetch` | Used only to present a share link. |
| `wrapKeyCache` | `localStorage` | Set to `false` to keep no period keys between calls. |
| `clientBound` | `false` | Asks the issuer to encrypt the returned keys to this client. The issuer must support it. |

## When the Article Stays Locked

`processPage` returns every item, or rejects:

```typescript
try {
  client.renderToPage(await client.processPage());
} catch (error) {
  if (error.code === "dca_not_delivered") {
    // The issuer answered, but not with keys for every item
    console.log(error.details.missing); // ["bodytext"]
  }
  showPaywall();
}
```

An error thrown by your `unlockFn` is passed on unchanged, so you can attach
paywall details to it.

## Several Articles on One Page

Pass each article's element as `root`:

```typescript
for (const article of document.querySelectorAll("article")) {
  const content = await client.processPage({ root: article });
  client.renderToPage(content, article);
}
```

## Stored Period Keys

When the issuer returns period keys, the client stores them in `localStorage`.
The next article in the same access group then opens without a request.

Set `wrapKeyCache: false` if every read must reach the issuer, for example to
count metered reads.

## Share Links

The client reads the grant from `?share=` in the page's URL. It first tries an
ordinary unlock, then uses the grant for anything still locked. Nothing needs to
be configured.

The grant is sent with `shareFetch`, never with `unlockFn`, so the reader's own
credentials can't replace it.

To ignore the parameter, pass `shareToken: null` to `processPage`.

## React

```tsx
"use client";

import { useEffect, useRef, useState } from "react";
import { DcaClient } from "@sesamy/capsule";

const unlockUrls = { sesamy: "https://issuer.example/dca/unlock" };

export function LockedArticle({ markup }: { markup: string }) {
  const root = useRef<HTMLDivElement>(null);
  const [locked, setLocked] = useState(true);

  useEffect(() => {
    const element = root.current!;
    const client = new DcaClient({ unlockUrls });
    let current = true;
    setLocked(true);
    client
      .processPage({ root: element })
      .then((content) => {
        if (!current) return; // another article has taken its place
        client.renderToPage(content, element);
        setLocked(false);
      })
      .catch(() => {
        if (current) setLocked(true);
      });
    return () => {
      current = false;
    };
  }, [markup]);

  // The key gives each article a new element, so no text is left from the last one
  return (
    <div ref={root} key={markup}>
      <div dangerouslySetInnerHTML={{ __html: markup }} />
      <div data-dca-content-name="bodytext" suppressHydrationWarning />
      {locked && <p>This article is for subscribers.</p>}
    </div>
  );
}
```

`markup` comes from `publisher.render()` on the server. Never pass the readable
text to a client component: Next.js puts its props in the page's HTML, where
anyone can read them.

## Running Code After Unlock

`renderToPage` sends a `dca:rendered` event when the content is in place. The
[Ads API](/ads-api) describes it, along with `dca:locked` and `dca:error`.

## Pages in the 0.10 Format

`processPage` and `renderToPage` read 0.10 pages too, so cached pages keep
working while you move to v1. The step-by-step methods (`parsePage`, `unlock`,
`decrypt`) read 0.10 pages only. They are described in the
[package README](https://github.com/sesamyab/capsule/tree/main/packages/capsule-client#readme).
