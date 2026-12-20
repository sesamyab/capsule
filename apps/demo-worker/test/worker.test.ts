/** Runs the built Worker in workerd, the Cloudflare Workers runtime. */

import {
  exportP256KeyPairPem,
  generateEcdhP256KeyPair,
  generateEcdsaP256KeyPair,
} from "@sesamy/capsule-server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { unstable_startWorker } from "wrangler";

const SUBSCRIBER = { Cookie: "demo_subscriber=1" };
const LOCKED_TEXT = "seven of the nine members";

let worker: Awaited<ReturnType<typeof unstable_startWorker>>;

async function pemPair(pair: CryptoKeyPair) {
  return exportP256KeyPairPem(pair.privateKey, pair.publicKey);
}

const text = (value: string) => ({ type: "plain_text" as const, value });

beforeAll(async () => {
  const signing = await pemPair(await generateEcdsaP256KeyPair());
  const issuer = await pemPair(await generateEcdhP256KeyPair());
  worker = await unstable_startWorker({
    config: "wrangler.jsonc",
    bindings: {
      PUBLISHER_ES256_PRIVATE_KEY: text(signing.privateKeyPem),
      PUBLISHER_ES256_PUBLIC_KEY: text(signing.publicKeyPem),
      ISSUER_ECDH_PRIVATE_KEY: text(issuer.privateKeyPem),
      ISSUER_ECDH_PUBLIC_KEY: text(issuer.publicKeyPem),
      PERIOD_SECRET: text(Buffer.alloc(32, 7).toString("base64")),
    },
    dev: { server: { port: 0 }, inspector: false, logLevel: "error" },
  });
  await worker.ready;
}, 60_000);

afterAll(() => worker?.dispose());

const get = (path: string, headers = {}) => worker.fetch(`http://localhost${path}`, { headers });

describe("demo Worker", () => {
  it("sends the encrypted article to a visitor", async () => {
    const html = await (await get("/article/harbour-plan")).text();
    expect(html).toContain('class="dca-data"');
    expect(html).toContain('class="dca-sealed-content"');
    expect(html).not.toContain(LOCKED_TEXT);
  });

  it("sends the readable article to a subscriber, and lets no shared cache keep it", async () => {
    const response = await get("/article/harbour-plan", SUBSCRIBER);
    const html = await response.text();
    expect(html).toContain(LOCKED_TEXT);
    expect(html).not.toContain("dca-data");
    expect(response.headers.get("Cache-Control")).toBe("private, no-store");
  });

  it("keeps the article locked for a visitor who comes after a subscriber", async () => {
    await (await get("/article/harbour-plan", SUBSCRIBER)).text();
    expect(await (await get("/article/harbour-plan")).text()).not.toContain(LOCKED_TEXT);
  });

  it("leaves the unlock to the browser on request", async () => {
    const html = await (await get("/article/harbour-plan?unlock=browser", SUBSCRIBER)).text();
    expect(html).toContain('class="dca-data"');
    expect(html).not.toContain(LOCKED_TEXT);
    expect((await get("/browser.js")).status).toBe(200);
  });

  it("answers the browser's unlock request by session, whatever the URL asks for", async () => {
    const html = await (await get("/article/harbour-plan")).text();
    const data = JSON.parse(/class="dca-data">(.*?)<\/script>/s.exec(html)![1]);
    const { issuerName, keyId, sealed } = data.issuerData[0];
    const body = JSON.stringify({
      version: data.version,
      issuerName,
      resourceJWT: data.resourceJWT,
      keyId,
      sealed,
    });
    const unlock = (path: string, headers = {}) =>
      worker.fetch(`http://localhost${path}`, { method: "POST", headers, body });

    expect((await unlock("/api/unlock", SUBSCRIBER)).status).toBe(200);
    expect((await unlock("/api/unlock?access=tier")).status).toBe(401);
  });
});
