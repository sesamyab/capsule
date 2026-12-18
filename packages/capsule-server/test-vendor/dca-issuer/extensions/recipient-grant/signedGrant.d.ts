// Sesamy-owned declaration for the vendored recipient-grant signed form (not
// upstream). See ../../integration-issuer/createIssuerCore.d.ts for why.

/** What the signed store hands the recipient-grant issuer for an admitted token. */
export interface GrantRecord {
  purpose: 'recipient-unlock';
  issuerId: string;
  publisherRegistrationId: string;
  resourceId: string;
  contentNames: string[];
  notBeforeMs: number;
  expiresAtMs: number;
  revoked: boolean;
}

/** One onboarded grant-signing key, by publisher identity and `kid`. */
export interface SignedGrantKeyEntry {
  key: CryptoKey;
  alg: 'ES256' | 'HS256';
  purpose: 'recipient-unlock';
  /** Must equal the token's `publisher` claim. */
  publisher: string;
  publisherRegistrationId: string;
  /** The issuing authority a token's optional `iss` must equal. */
  issuer: string;
  /** The longest `exp - iat` admitted. */
  maxLifetimeSeconds: number;
}

export interface SignedGrantConfig {
  keys: Record<string, Record<string, SignedGrantKeyEntry>>;
  issuerId: string;
  /** A token's optional `aud` must include this. */
  audience?: string;
}

export function createSignedGrantStore(config: SignedGrantConfig): {
  get(token: string, options?: { nowMs?: number }): Promise<GrantRecord | null>;
};

/** The publisher side; used here only by tests, as Capsule publishers mint with it. */
export function mintSignedRecipientGrant(input: {
  request: unknown;
  authorize: (request: any) => unknown;
  signer: { kid: string; alg: 'ES256' | 'HS256'; key: CryptoKey };
}): Promise<string>;
