// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

import type {
  ClientBoundKeyCapability,
  OpenedContent,
  UnlockResult,
} from "../../integration-client/createBrowserClient.js";

export interface RecipientGrantHostOptions {
  root: { querySelectorAll(selector: string): unknown };
  /** Trusted client-host configuration, obtained independently of the grant. */
  issuer: { issuerName: string; unlockUrl: string; publisherOrigin: string; resourceId: string };
  /** Browser Fetch; the grant is sent with credentials "omit" and redirect "error". */
  fetch: typeof globalThis.fetch;
  /** The bearer grant, presented as `Authorization: Bearer <grantReference>`. */
  grantReference: string;
  /** Epoch milliseconds after which this host drops the grant. */
  retainUntil: number;
  clientBoundKeyCapability?: ClientBoundKeyCapability;
}

export interface RecipientGrantBrowserHost {
  /** Presents the grant for the names not in `openedNames`; null when none is left. */
  unlockUnresolved(contentNames: string[], openedNames?: string[]): Promise<UnlockResult | null>;
  openLocal(contentName: string): Promise<OpenedContent>;
  clearGrant(): void;
}

export function createRecipientGrantBrowserHost(
  config: RecipientGrantHostOptions,
): RecipientGrantBrowserHost;
