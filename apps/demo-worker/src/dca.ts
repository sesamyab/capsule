import { unlockDcaDelivery } from "@sesamy/capsule";
import { createDcaPublisher, type DcaPublisher, type DcaRenderOutput } from "@sesamy/capsule-server";
import { createDemoIssuer, type DemoIssuer } from "@sesamy/demo-issuer";
import { articles, type Article } from "./articles";

export interface Env {
  PUBLISHER_ORIGIN: string;
  PUBLISHER_ES256_PRIVATE_KEY: string;
  PUBLISHER_ES256_PUBLIC_KEY: string;
  /** Only because the demo is its own issuer. A real publisher never holds this key. */
  ISSUER_ECDH_PRIVATE_KEY: string;
  ISSUER_ECDH_PUBLIC_KEY: string;
  PERIOD_SECRET: string;
}

export const ISSUER_NAME = "demo";
const ISSUER_KEY_ID = "demo-2026";
const SIGNING_KID = "demo-signing-2026";

// Kept for the life of the isolate. Store the finished object, not the promise:
// a request must not wait for work that another request started.
let publisher: DcaPublisher | undefined;
let issuer: DemoIssuer | undefined;

async function getPublisher(env: Env): Promise<DcaPublisher> {
  publisher ??= await createDcaPublisher({
    origin: env.PUBLISHER_ORIGIN,
    signingKeyPem: env.PUBLISHER_ES256_PRIVATE_KEY,
    signingKid: SIGNING_KID,
    periodKeySecret: env.PERIOD_SECRET,
    issuers: [
      { issuerName: ISSUER_NAME, keyId: ISSUER_KEY_ID, publicKeyPem: env.ISSUER_ECDH_PUBLIC_KEY },
    ],
  });
  return publisher;
}

async function getIssuer(env: Env): Promise<DemoIssuer> {
  issuer ??= await createDemoIssuer({
    issuerName: ISSUER_NAME,
    keyId: ISSUER_KEY_ID,
    openingKeyPem: env.ISSUER_ECDH_PRIVATE_KEY,
    publisher: {
      origin: env.PUBLISHER_ORIGIN,
      signingKid: SIGNING_KID,
      signingPublicKeyPem: env.PUBLISHER_ES256_PUBLIC_KEY,
    },
    accessGroupFor: (resourceId) =>
      Object.hasOwn(articles, resourceId) ? articles[resourceId].tier : undefined,
  });
  return issuer;
}

export async function renderArticle(env: Env, id: string, article: Article): Promise<DcaRenderOutput> {
  return (await getPublisher(env)).render({
    resourceId: id,
    data: { title: article.title },
    items: [{ name: "bodytext", value: article.body, accessGroups: [article.tier] }],
  });
}

/** The issuer's answer to one unlock request. The session decides, not the caller. */
export async function answerUnlock(env: Env, body: string, isSubscriber: boolean): Promise<Response> {
  const url = new URL("/api/unlock", env.PUBLISHER_ORIGIN);
  if (isSubscriber) url.searchParams.set("access", "tier");
  return (await getIssuer(env)).unlock(new Request(url, { method: "POST", body }));
}

/** The readable article for a subscriber, or null: then send the encrypted one. */
export async function unlockArticle(
  env: Env,
  { dcaData, sealedContent }: DcaRenderOutput,
  isSubscriber: boolean,
): Promise<string | null> {
  if (!isSubscriber) return null;
  try {
    const content = await unlockDcaDelivery(
      { dcaData, sealedContent },
      {
        publisherOrigin: env.PUBLISHER_ORIGIN,
        unlockUrls: { [ISSUER_NAME]: `${env.PUBLISHER_ORIGIN}/api/unlock` },
        unlockFn: async (_url, request) => {
          // The demo's issuer runs in this Worker. A real site calls its
          // issuer with fetch and the reader's access token.
          const response = await answerUnlock(env, JSON.stringify(request), isSubscriber);
          if (!response.ok) throw new Error(`Unlock failed: ${response.status}`);
          return response.json();
        },
      },
    );
    return content.bodytext;
  } catch (error) {
    console.error("Unlock in the Worker failed, sending the encrypted article:", error);
    return null;
  }
}
