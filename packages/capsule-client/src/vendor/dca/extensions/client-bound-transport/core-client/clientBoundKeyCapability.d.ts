// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

import type { ClientBoundKeyCapability } from "../../../integration-client/createBrowserClient.js";

/** A non-extractable private key and its public half, already exported as a JWK. */
export interface ClientKeyPair {
  privateKey: CryptoKey;
  publicKey: JsonWebKey;
}

/** One client-bound method's client profile, e.g. the ECDH-P256 module namespace. */
export interface ClientBoundProfile {
  METHOD: string;
  [member: string]: unknown;
}

export function clientBoundKeyCapability(
  keyPair: ClientKeyPair,
  profile: ClientBoundProfile,
): ClientBoundKeyCapability & { assertCanOpenChainKeys(): void };
