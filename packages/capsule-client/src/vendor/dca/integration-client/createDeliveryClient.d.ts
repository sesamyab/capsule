// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// Declares only the surface we import, from the JSDoc in the .js beside it.
// createBrowserClient wraps this entry, so the shared types live there.

import type { BrowserClient, BrowserClientConfig } from "./createBrowserClient.js";

/** One captured delivery: what JsonDeliveryReader and MarkupDeliveryReader answer. */
export interface DeliveryReader {
  readonly dcaData: unknown;
  readonly publisherOrigin: string;
  /** The item's base64url ciphertext, or null when the delivery lacks it. */
  extract(contentName: string): string | null;
}

export type DeliveryClientConfig = Omit<BrowserClientConfig, "root"> & { reader: DeliveryReader };

export function createDeliveryClient(config: DeliveryClientConfig): BrowserClient;
