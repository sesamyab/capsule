# Unlock on the Server

You can unlock an article before the page is sent. The reader then gets readable
HTML straight away, with no flash of a locked article and no JavaScript needed to
read it.

| | In the browser | On the server |
| --- | --- | --- |
| The page can be cached for everyone | Yes | No, each reader gets their own |
| Article is readable on first paint | No | Yes |
| Asks the issuer | Once per period for subscribers | On every page view |
| Share links | Yes | No, leave them to the browser |

Use both: try on the server, and send the encrypted article if that fails. The
browser can then still unlock it.

## The Unlock Function

This works in every environment below. It uses only `fetch` and Web Crypto.

```bash
npm install @sesamy/capsule@next @sesamy/capsule-server@next
```

```typescript
// unlock.ts
import { unlockDcaDelivery } from "@sesamy/capsule";
import type { DcaRenderOutput } from "@sesamy/capsule-server";

const ORIGIN = "https://www.acme-news.example";
const UNLOCK_URL = "https://api2.sesamy.com/content/unlock";
const VENDOR_ID = "acme";

/** The readable items by name, or null if the reader can't open the article. */
export async function unlockArticle(
  { dcaData, sealedContent }: DcaRenderOutput,
  accessToken: string | undefined,
): Promise<Record<string, string> | null> {
  if (!accessToken) return null;
  try {
    return await unlockDcaDelivery(
      { dcaData, sealedContent },
      {
        publisherOrigin: ORIGIN,
        unlockUrls: { sesamy: UNLOCK_URL },
        unlockFn: async (url, request) => {
          const response = await fetch(url, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${accessToken}`,
            },
            // Sesamy takes the DCA request inside its own envelope
            body: JSON.stringify({ delivery: "dca", vendorId: VENDOR_ID, request }),
            signal: AbortSignal.timeout(3000),
          });
          if (!response.ok) throw new Error(`Unlock failed: ${response.status}`);
          return response.json();
        },
      },
    );
  } catch (error) {
    console.error("Could not unlock on the server:", error);
    return null;
  }
}
```

`accessToken` is the reader's own token, from the session on your server. Another
DCA issuer takes `JSON.stringify(request)` as the body, without the envelope.

## Three Rules

1. **Never put an unlocked page in a shared cache.** Send
   `Cache-Control: private, no-store`. The encrypted article is the same for
   everyone, so you can cache the result of `publisher.render()`.
2. **Set `publisherOrigin` in your own configuration**, not from the request.
   `unlockDcaDelivery` refuses content signed for another site.
3. **Don't share a `DcaClient` between readers.** It can keep one reader's keys.
   `unlockDcaDelivery` keeps none.

## Next.js on Vercel

Encrypt and unlock in a server component. The default Node.js runtime works as it
is.

```tsx
// app/article/[id]/page.tsx
import { cookies } from "next/headers";
import { getPublisher } from "@/lib/publisher";
import { getArticle } from "@/lib/articles";
import { unlockArticle } from "@/lib/unlock";
import { LockedArticle } from "@/components/LockedArticle";

// Rendered for each reader, and sent with no-store
export const dynamic = "force-dynamic";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const article = await getArticle(id);

  const publisher = await getPublisher();
  const delivery = await publisher.render({
    resourceId: id,
    data: { entitlementScopes: ["sid:acme-plus-monthly"] },
    items: [{ name: "bodytext", value: article.body }],
  });

  const accessToken = (await cookies()).get("access_token")?.value;
  const content = await unlockArticle(delivery, accessToken);

  return (
    <article>
      <h1>{article.title}</h1>
      {content ? (
        <div dangerouslySetInnerHTML={{ __html: content.bodytext }} />
      ) : (
        <LockedArticle markup={delivery.markup} />
      )}
    </article>
  );
}
```

`LockedArticle` is the component from the [client guide](/client#react).

- Add the keys as environment variables in Vercel, for both Production and
  Preview.
- Don't wrap `unlockArticle` in `unstable_cache` or `"use cache"`.
- Don't pass `article.body` to a client component. Its props end up in the page,
  also for readers without access.

**Try it:** [an article unlocked on the server](/article/premium-guide/server).
The code is in
[apps/demo](https://github.com/sesamyab/capsule/tree/main/apps/demo/src/lib/server-unlock.ts).

## Cloudflare Workers

Both packages run in a Worker without `nodejs_compat`.

```typescript
// src/index.ts
import { createDcaPublisher, type DcaPublisher } from "@sesamy/capsule-server";
import { getArticle } from "./articles";
import { unlockArticle } from "./unlock";

interface Env {
  PUBLISHER_SIGNING_KEY: string;
  PUBLISHER_SIGNING_KID: string;
  SESAMY_ISSUER_KEY_ID: string;
  SESAMY_ISSUER_PUBLIC_KEY: string;
}

// Reused between requests. Store the publisher, not the promise.
let publisher: DcaPublisher | undefined;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    publisher ??= await createDcaPublisher({
      origin: "https://www.acme-news.example",
      signingKeyPem: env.PUBLISHER_SIGNING_KEY,
      signingKid: env.PUBLISHER_SIGNING_KID,
      issuers: [
        {
          issuerName: "sesamy",
          keyId: env.SESAMY_ISSUER_KEY_ID,
          publicKeyPem: env.SESAMY_ISSUER_PUBLIC_KEY,
        },
      ],
    });

    const article = await getArticle(new URL(request.url).pathname);
    if (!article) return new Response("Not found", { status: 404 });

    const delivery = await publisher.render({
      resourceId: article.id,
      data: { entitlementScopes: ["sid:acme-plus-monthly"] },
      items: [{ name: "bodytext", value: article.body }],
    });

    const cookies = request.headers.get("Cookie") ?? "";
    const accessToken = /(?:^|;\s*)access_token=([^;]+)/.exec(cookies)?.[1];
    const content = await unlockArticle(delivery, accessToken);

    const body = content
      ? content.bodytext
      : `<div data-dca-content-name="bodytext"></div>${delivery.markup}`;
    return new Response(`<!doctype html><h1>${article.title}</h1>${body}`, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "private, no-store",
      },
    });
  },
};
```

Store the private key as a secret:

```bash
npx wrangler secret put PUBLISHER_SIGNING_KEY
```

To save work on busy articles, keep the result of `publisher.render()` in KV or
the Cache API. Never keep the result of `unlockArticle` there.

There is a complete Worker, with sign-in and the browser as a fallback, in
[apps/demo-worker](https://github.com/sesamyab/capsule/tree/main/apps/demo-worker).

## AWS Lambda

Use an ordinary Lambda function with Node.js 20 or later, behind CloudFront or
API Gateway:

```typescript
// handler.ts
import { createDcaPublisher } from "@sesamy/capsule-server";
import { getArticle } from "./articles";
import { unlockArticle } from "./unlock";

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

export async function handler(event: { rawPath: string; cookies?: string[] }) {
  const article = await getArticle(event.rawPath);
  if (!article) return { statusCode: 404, body: "Not found" };

  const delivery = await publisher.render({
    resourceId: article.id,
    data: { entitlementScopes: ["sid:acme-plus-monthly"] },
    items: [{ name: "bodytext", value: article.body }],
  });

  const accessToken = event.cookies
    ?.find((cookie) => cookie.startsWith("access_token="))
    ?.slice("access_token=".length);
  const content = await unlockArticle(delivery, accessToken);

  const body = content
    ? content.bodytext
    : `<div data-dca-content-name="bodytext"></div>${delivery.markup}`;
  return {
    statusCode: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "private, no-store",
    },
    body: `<!doctype html><h1>${article.title}</h1>${body}`,
  };
}
```

In CloudFront, forward the session cookie to the function and use the
`CachingDisabled` cache policy for these pages. Build the function as an ES
module, since it creates the publisher with a top-level `await`.

**Lambda@Edge** is a poor fit. It has no environment variables for the keys, and
it can't read the page your origin returns.

**CloudFront Functions** can't unlock an article. They can make one network call,
limited to 10 KB and one second, but have no Web Crypto to decrypt with.

## When Unlocking Fails

`unlockDcaDelivery` returns every item or rejects:

| Error | Meaning |
| --- | --- |
| The error your `unlockFn` threw | The issuer refused or could not be reached. |
| `code: "dca_not_delivered"` | The issuer answered without keys for every item. `details.missing` lists them. |
| `code: "dca_origin_mismatch"` | The content is signed for another site than `publisherOrigin`. |
| `code: "dca_not_text"` | An item is not UTF-8 text, for example an image. Only text can be unlocked this way. |

The example above handles them all the same way: log the error and send the
encrypted article.
