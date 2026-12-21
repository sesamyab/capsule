/**
 * A news site in one Cloudflare Worker. It encrypts each article, and opens it
 * for signed-in subscribers before the page is sent. Everyone else gets the
 * encrypted article.
 */

import { articles, type Article } from "./articles";
import { answerUnlock, renderArticle, unlockArticle, type Env } from "./dca";

const COOKIE = "demo_subscriber";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;

    if (route === "GET /") return page("Acme News", frontPage());
    if (route === "POST /sign-in") return session(request, `${COOKIE}=1`);
    if (route === "POST /sign-out") return session(request, `${COOKIE}=; Max-Age=0`);
    if (route === "POST /api/unlock") {
      return answerUnlock(env, await request.text(), isSubscriber(request));
    }

    const id = /^GET \/article\/([\w-]+)$/.exec(route)?.[1];
    if (id && Object.hasOwn(articles, id)) {
      // ?unlock=browser skips the Worker's unlock, to show the browser's
      const inBrowser = url.searchParams.get("unlock") === "browser";
      return articlePage(env, id, articles[id], isSubscriber(request), inBrowser);
    }
    return new Response("Not found", { status: 404 });
  },
};

async function articlePage(
  env: Env,
  id: string,
  article: Article,
  subscriber: boolean,
  inBrowser: boolean,
): Promise<Response> {
  const delivery = await renderArticle(env, id, article);
  const body = inBrowser ? null : await unlockArticle(env, delivery, subscriber);

  const locked = `
    <div data-dca-content-name="bodytext"><p><em>This article is for subscribers.</em></p></div>
    ${delivery.markup}
    <script type="module" src="/browser.js"></script>`;

  return page(
    article.title,
    `<p><a href="/">Acme News</a></p>
    <h1>${article.title}</h1>
    <form method="post" action="/${subscriber ? "sign-out" : "sign-in"}">
      <button>${subscriber ? "Sign out" : "Sign in as a subscriber"}</button>
    </form>
    <p>${article.teaser}</p>
    ${body === null ? locked : `<div data-unlocked-by="worker">${body}</div>`}
    <p><a href="?unlock=${inBrowser ? "worker" : "browser"}">
      Unlock in the ${inBrowser ? "Worker" : "browser"} instead
    </a></p>`,
  );
}

function frontPage(): string {
  const links = Object.entries(articles).map(
    ([id, { title }]) => `<li><a href="/article/${id}">${title}</a></li>`,
  );
  return `<h1>Acme News</h1><ul>${links.join("")}</ul>`;
}

function page(title: string, body: string): Response {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>
    <meta name="viewport" content="width=device-width">
    <style>body{font:18px/1.6 system-ui;max-width:40rem;margin:2rem auto;padding:0 1rem}</style>
    </head><body>${body}</body></html>`,
    {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        // The page depends on who is reading, so no shared cache may keep it
        "Cache-Control": "private, no-store",
      },
    },
  );
}

function isSubscriber(request: Request): boolean {
  const cookies = (request.headers.get("Cookie") ?? "").split(/;\s*/);
  return cookies.includes(`${COOKIE}=1`);
}

/** Set the demo session and return to the page the button was on. */
function session(request: Request, cookie: string): Response {
  const { origin } = new URL(request.url);
  const referer = request.headers.get("Referer");
  const back = referer && URL.canParse(referer) ? new URL(referer) : null;
  return new Response(null, {
    status: 303,
    headers: {
      Location: back?.origin === origin ? back.pathname + back.search : "/",
      "Set-Cookie": `${cookie}; Path=/; HttpOnly; SameSite=Lax`,
    },
  });
}
