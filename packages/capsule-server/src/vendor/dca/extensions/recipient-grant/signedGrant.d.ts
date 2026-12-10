// Sesamy-owned declaration for a vendored DCA publisher entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

// The package compiles without the DOM lib, so name Web Crypto's key type the
// way src/web-crypto.ts does.
type CryptoKey = Awaited<ReturnType<(typeof globalThis.crypto)['subtle']['importKey']>>;

export interface RecipientGrantSigner {
  kid: string;
  alg: 'ES256' | 'HS256';
  /** ES256: ECDSA P-256 private key; HS256: HMAC SHA-256 secret of at least 256 bits. Usage `sign`. */
  key: CryptoKey;
}

/**
 * Mint a `dca-share+jwt` grant from already authorized scope. `authorize` returns
 * the claims (publisher, sub, contentNames, iat, exp, optional nbf/iss/aud); the
 * signer adds `jti`. Returns the compact token.
 */
export function mintSignedRecipientGrant<Request = unknown>(input: {
  request: Request;
  authorize: (request: Request) => unknown;
  signer: RecipientGrantSigner;
}): Promise<string>;

/** One onboarded grant verification key, as the issuer's trusted configuration holds it. */
export interface RecipientGrantKeyEntry {
  key: CryptoKey;
  alg: 'ES256' | 'HS256';
  purpose: 'recipient-unlock';
  publisher: string;
  publisherRegistrationId: string;
  issuer: string;
  contentNames?: string[];
  maxLifetimeSeconds: number;
  retired?: boolean;
}

/** The grant-store record a verified grant answers. */
export interface VerifiedRecipientGrant {
  purpose: 'recipient-unlock';
  issuerId: string;
  publisherRegistrationId: string;
  resourceId: string;
  contentNames: string[];
  notBeforeMs: number;
  expiresAtMs: number;
  revoked: false;
}

/**
 * Verify a grant under trusted issuer-local onboarding, keyed by publisher
 * then header kid. Answers null for any token that does not verify.
 */
export function verifySignedRecipientGrant(
  token: string,
  config: {
    keys: Record<string, Record<string, RecipientGrantKeyEntry>>;
    issuerId: string;
    audience?: string;
    requireAudience?: boolean;
    now?: () => number;
    revoked?: (jti: string, entry: RecipientGrantKeyEntry) => Promise<boolean> | boolean;
  },
  options?: { nowMs?: number }
): Promise<VerifiedRecipientGrant | null>;
