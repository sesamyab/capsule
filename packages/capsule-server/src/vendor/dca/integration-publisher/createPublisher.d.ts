// Sesamy-owned declaration for a vendored DCA publisher entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

// The package compiles without the DOM lib, so name Web Crypto's key type the
// way src/web-crypto.ts does.
type CryptoKey = Awaited<ReturnType<(typeof globalThis.crypto)['subtle']['importKey']>>;

/** core-publisher/Sealer.js IssuerConfig */
export interface IssuerConfig {
  issuerName: string;
  keyId: string;
  /** The envelope provisioning token, 'ecdh-p256' or 'rsa-oaep'. */
  algorithm: string;
  publicKey: CryptoKey;
  /** Trusted endpoint caps; omitted values use reference deployment assumptions. */
  limits?: Partial<Record<'maxBodyBytes' | 'maxEntries' | 'maxEntriesPerGroup', number>>;
  /** Trusted chain supply capacity, default 16. */
  maxChainMembersPerMessage?: number;
  /** Bound for client-added serialized fields. */
  clientRequestExtraBytes?: number;
  /** An extension envelope procedure for every seal to this issuer. */
  envelope?: string;
}

/** core-publisher/Sealer.js PeriodKeySupply */
export interface PeriodKeySupply {
  derive(accessGroup: string, t: string): Promise<Uint8Array>;
  familyPlan?(accessGroup: string, now: Date, period: object, chainRequested: boolean): object;
}

/** core-shared--publisher-issuer/periodKeys.js Period */
export interface Period {
  /** Period length in minutes. */
  length?: number;
  /** How many periods a render ships, current first. */
  slots?: number;
}

/** core-publisher/Sealer.js KeySealing */
export interface KeySealing {
  seal(keyBytes: Uint8Array, publicKey: CryptoKey, algorithm: string, options: unknown): Promise<string>;
}

/** core-publisher/contentKeyWrap.js ContentKeyWrapStrategy; coordinate and wrap shapes left open. */
export interface ContentKeyWrapStrategy {
  aad(coordinate: unknown): Uint8Array | undefined;
  entry(wrap: unknown): object;
}

/** core-publisher/publisherComposition.js PublisherContribution; only `name` is pinned here. */
export interface PublisherContribution {
  name: string;
  [seam: string]: unknown;
}

/**
 * core-publisher/issuerSupplyPlan.js DeclaredIssuerSupplyPlan. The two selections
 * are required (the reference has no default scope); an empty list supplies none.
 */
export interface DeclaredIssuerSupplyPlan {
  contentKeyNames: string[];
  suppliedAccessGroups: string[];
  reachableContentNames?: string[];
  issuerMembers?: Record<string, unknown>;
  contentKeyWrap?: object;
  periodKeyDelivery?: Record<string, ('period-keys' | 'chain-keys')[]>;
  periodKeySourceTs?: Record<string, string[]>;
}

export interface PublisherEntryConfig {
  origin: string;
  developmentHttpOrigin?: boolean;
  clock: { now: () => Date };
  random: { bytes: (n: number) => Uint8Array };
  /** ECDSA P-256 private keys by kid. */
  signingKeys: Record<string, CryptoKey>;
  /** Required once more than one key is held. */
  signingKid?: string;
  issuers: IssuerConfig[];
  issuerSupplyPlanFor: (
    issuer: IssuerConfig,
    render: { accessGroups: string[]; contentNames: string[]; now: Date }
  ) => DeclaredIssuerSupplyPlan;
  periodKeySupply?: PeriodKeySupply;
  period?: Period;
  keySealing?: KeySealing;
  contentKeyWrapStrategy?: ContentKeyWrapStrategy;
}

export interface PublishTextItem {
  name: string;
  value: string;
  contentType: string;
  accessGroups?: string[];
}

export interface PublishBytesItem {
  name: string;
  value: Uint8Array;
  contentType: string;
  accessGroups?: string[];
}

export interface PublishRepresentationItem {
  name: string;
  value: { bytes: Uint8Array; contentType: string; contentEncodings: string[] };
  contentType?: never;
  accessGroups?: string[];
}

export type PublishItem<Fields = {}> = (
  | PublishTextItem
  | PublishBytesItem
  | PublishRepresentationItem
) &
  Fields;

export interface PublishInput<Fields = {}> {
  resourceId: string;
  /** Publisher metadata the resource JWT signs. */
  data: object;
  items: PublishItem<Fields>[];
}

export interface SealedContentKeyEntry {
  accessGroup: string;
  period: string;
  /** base64url contentKey wrapped under the periodKey. */
  key: string;
}

export interface ContentDataRecord {
  contentName: string;
  contentType: string;
  contentEncodings?: string[];
  keys?: SealedContentKeyEntry[];
}

export interface DcaData {
  version: string;
  resource: { renderId: string; origin: string; issuedAt: string; resourceId: string; data: object };
  /** ES256 over `resource`, shared across issuers. */
  resourceJWT: string;
  periodGeometry?: { chainsPerDay?: number; periodMinutes: number };
  contentData: ContentDataRecord[];
  issuerData: Array<{
    issuerName: string;
    sealed: {
      contentKeys?: { contentName: string; key: string }[];
      periodKeys?: { accessGroup: string; period: string; key: string }[];
      chainKeys?: { accessGroup: string; cutoff: string; key: string }[];
    };
    keyId: string;
  }>;
}

export interface Render {
  dcaData: DcaData;
  /** base64url ciphertext per contentName. */
  sealedContent: Record<string, string>;
}

export interface Publisher<Fields = {}> {
  publish(render: PublishInput<Fields>): Promise<Render>;
}

export function createPublisher(
  config: PublisherEntryConfig,
  ...contributions: PublisherContribution[]
): Publisher;
