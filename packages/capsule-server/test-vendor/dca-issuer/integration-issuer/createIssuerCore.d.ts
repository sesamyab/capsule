// Sesamy-owned declaration for the vendored DCA issuer entry (not upstream),
// copied from api-proxy's apps/api/src/vendor/dca/integration-issuer/createIssuerCore.d.ts
// (same upstream commit, byte-identical .js). Used only by tests that open
// what the publisher seals.
//
// The upstream files carry `// @ts-check`, so letting TypeScript follow the
// import into them type-checks the whole reference implementation under our
// compiler settings, which infer some of its JSDoc differently. This file
// declares only the entry surface, so TypeScript stops here and the vendored
// JavaScript stays byte-identical to upstream.

// The package compiles without the DOM lib, so name Web Crypto's key type the
// way src/web-crypto.ts does.
type CryptoKey = Awaited<ReturnType<(typeof globalThis.crypto)['subtle']['importKey']>>;

/** One issuer opening key, as the engine's key store returns it. */
export type IssuerKeyEntry =
  | { algorithm: string; privateKey: CryptoKey; publicKey?: CryptoKey; envelopes?: string[] }
  | { retired: true };

/** The issuer keys one publisher registration may open with. */
export interface KeyStore {
  get(
    issuerName: string,
    keyId: string
  ): IssuerKeyEntry | undefined | Promise<IssuerKeyEntry | undefined>;
}

/** The publisher the host selected for one request, by its signing key id. */
export interface PublisherRegistration {
  /** The exact resourceJWT header kid this registration answers. */
  kid: string;
  /** The publisher's ES256 resource-signing public key. */
  publicKey: CryptoKey;
  /** An optional issuer-held limit on the signed browser origins. */
  origins?: string[];
  openingKeys: KeyStore;
}

/** What the policy is asked to decide over. */
export interface RequestedCoordinates {
  contentNames: string[];
  accessGroups: string[];
  periodCoordinates: Record<string, string[]>;
  sourcePeriodCoordinates?: Record<string, string[]>;
}

export interface PolicyDecisionInput<Principal, Context> {
  principal: Principal | null;
  context: Context;
  /** The verified signed publisher origin. */
  publisher: { origin: string };
}

export interface PolicyDecision<PolicyData = unknown> {
  contentNames?: string[];
  periodGrants?: { accessGroup: string; periods?: string[] }[];
  policyData?: PolicyData;
}

export interface VerifiedClaims {
  /** The deeply frozen, signature-verified resourceJWT payload. */
  resource: Record<string, unknown>;
}

export interface AccessPolicy<Principal = unknown, Context = unknown, PolicyData = unknown> {
  decide(
    claims: VerifiedClaims,
    requested: RequestedCoordinates,
    input: PolicyDecisionInput<Principal, Context>
  ): PolicyDecision<PolicyData> | Promise<PolicyDecision<PolicyData>>;
}

export interface EndpointResult<PolicyData = unknown> {
  /** The only part that crosses the wire. */
  response: { status: number; body: Record<string, unknown> };
  policyData: PolicyData | undefined;
  /** The refusal code the core reported, for logging; undefined on success. */
  code: string | undefined;
}

export interface UnlockEndpoint {
  handleDocument<PolicyData = unknown>(
    requestDocument: string,
    registration: PublisherRegistration,
    policyInput?: { principal?: unknown; context?: unknown },
    capturedAtMs?: number
  ): Promise<EndpointResult<PolicyData>>;
}

export interface IssuerEntryConfig {
  operatingIssuerNames: string[];
  accessPolicy: AccessPolicy<any, any, any>;
  errorDetail?: 'code' | 'uniform';
  /** Select period-key request processing (`sealed.periodKeys`); off when left out. */
  periodKeyInput?: boolean;
  limits?: { maxBodyBytes?: number; maxEntries?: number; maxEntriesPerGroup?: number };
}

export function createIssuerCore(config: IssuerEntryConfig): {
  engine: unknown;
  processor: unknown;
  endpoint: UnlockEndpoint;
};
