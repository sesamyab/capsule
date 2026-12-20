/** Unlocks the article in the browser when the Worker sent it encrypted. */

import { DcaClient } from "@sesamy/capsule";

const client = new DcaClient({
  // Must be https. unlockFn sends to the same path, so `wrangler dev` works too.
  unlockUrls: { demo: `https://${location.host}/api/unlock` },
  unlockFn: async (_url, request) => {
    const response = await fetch("/api/unlock", { method: "POST", body: JSON.stringify(request) });
    if (!response.ok) throw new Error(`Unlock failed: ${response.status}`);
    return response.json();
  },
  // Keep no keys, so signing out locks the articles again
  wrapKeyCache: false,
});

try {
  client.renderToPage(await client.processPage());
} catch (error) {
  console.info("The article stays locked:", error);
}
