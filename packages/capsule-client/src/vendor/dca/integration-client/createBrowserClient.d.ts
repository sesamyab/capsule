// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

import type { CacheStorage, PeriodKeyCache } from "../adapter-client/PeriodKeyCache.js";

/** createDeliveryClient.js transport: one POST, the HTTP answer with its JSON parsed. */
export interface DcaTransport {
  post(
    url: string,
    request: object,
    context: { origin: string },
  ): Promise<{ status: number; contentType: string | null; body?: unknown }>;
}

/** core-client/ContentKeyResolver.js ClientBoundKeyCapability, as composeClient takes it. */
export interface ClientBoundKeyCapability {
  publicKey: JsonWebKey;
  openDeliveredKeys(transport: unknown): unknown;
  assertCanOpenChainKeys?(): void;
}

export interface OpenedContent {
  contentName: string;
  contentType: string;
  bytes: Uint8Array;
}

export type UnlockResult =
  | { status: number; body: unknown; application: unknown }
  | { skipped: "no-eligible-route"; application: null }
  | { skipped: "cached-denial"; retryAt: number; application: null };

export interface BrowserClientConfig {
  root: { querySelectorAll(selector: string): unknown };
  issuerName: string;
  transport: DcaTransport;
  /** Trusted host configuration; never read from the delivery. */
  unlockUrl?: string | null;
  /** A cache this client uses as handed. Refused together with `storage`. */
  cache?: PeriodKeyCache;
  /** What a cache built by this client is kept in; an in-memory Map when omitted. */
  storage?: CacheStorage;
  /** Whether requests relay the sealed period keys of unresolved items. Default false. */
  relayPeriodKeys?: boolean;
  clientBoundKeyCapability?: ClientBoundKeyCapability;
}

/** The page view this client captured; only the members we read. */
export interface DcaDataView {
  contentNames(): string[];
  readonly resourceJWT: unknown;
  readonly publisherOrigin: string | undefined;
}

export interface BrowserClient {
  readonly dcaData: DcaDataView;
  /** Which names the keys this client holds already open, without a request. */
  resolve(contentNames: string[]): Promise<{ covered: string[]; missing: string[] }>;
  /** One attempt against the selected issuer. A transport rejection propagates unchanged. */
  unlock(contentNames: string[]): Promise<UnlockResult>;
  /** Open one item with keys already held; rejects when none opens it. */
  openLocal(contentName: string): Promise<OpenedContent>;
}

export function createBrowserClient(config: BrowserClientConfig): BrowserClient;
