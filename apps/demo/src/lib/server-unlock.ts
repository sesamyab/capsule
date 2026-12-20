/**
 * Unlocking on the server: the article is opened before the page is sent, so
 * the reader gets readable HTML without any client-side decryption.
 */

import { unlockDcaDelivery } from "@sesamy/capsule";
import type { DcaRenderOutput } from "@sesamy/capsule-server";
import { DEMO_ISSUER_NAME, getIssuer } from "./capsule";

/** Set by the demo's sign-in button. A real site reads the reader's session here. */
export const SUBSCRIBER_COOKIE = "demo_subscriber";

/**
 * The readable content per contentName, or null when the reader has no access
 * or the issuer can't be reached. The page then sends the encrypted article,
 * which the browser can still unlock.
 *
 * The result is for this reader only: never put it in a shared cache.
 */
export async function unlockOnServer(
  { dcaData, sealedContent }: DcaRenderOutput,
  { origin, isSubscriber }: { origin: string; isSubscriber: boolean },
): Promise<Record<string, string> | null> {
  if (!isSubscriber) return null;

  try {
    return await unlockDcaDelivery(
      { dcaData, sealedContent },
      {
        publisherOrigin: origin,
        unlockUrls: { [DEMO_ISSUER_NAME]: `${origin}/api/unlock` },
        unlockFn: async (url, request) => {
          // The demo's issuer runs in this process. A real site calls its
          // issuer with fetch and the reader's access token.
          const issuer = await getIssuer(origin);
          const response = await issuer.unlock(
            new Request(`${url}?access=tier`, { method: "POST", body: JSON.stringify(request) }),
          );
          if (!response.ok) throw new Error(`Unlock failed: ${response.status}`);
          return response.json();
        },
      },
    );
  } catch (error) {
    console.error("Server unlock failed, sending the encrypted article:", error);
    return null;
  }
}
