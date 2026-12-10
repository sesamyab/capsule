// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

/** The response-binding method name, "ECDH-P256". */
export const METHOD: string;
export function validateClientKeyPair(keyPair: { privateKey: CryptoKey; publicKey: JsonWebKey }): void;
export function publicKeyForOffer(publicKey: JsonWebKey): JsonWebKey;
export function assertCanOpenChainKeys(keyPair: { privateKey: CryptoKey; publicKey: JsonWebKey }): void;
export function assertCanOpenRawKeys(keyPair: { privateKey: CryptoKey; publicKey: JsonWebKey }): void;
export function open(transport: unknown, clientPrivateKey: CryptoKey, composedKinds?: unknown): Promise<unknown>;
