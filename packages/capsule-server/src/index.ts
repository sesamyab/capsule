/**
 * @sesamy/capsule-server
 *
 * Server-side DCA (Delegated Content Access) v1 publisher, built on the
 * vendored DCA reference implementation.
 *
 * @example
 * ```typescript
 * import { createDcaPublisher } from "@sesamy/capsule-server";
 *
 * const publisher = createDcaPublisher({
 *     origin: "https://www.acme-news.example",
 *     signingKeyPem: process.env.PUBLISHER_SIGNING_KEY!,
 *     signingKid: process.env.PUBLISHER_SIGNING_KID!,
 *     periodKeySecret: process.env.PERIOD_KEY_SECRET!,
 *     issuers: [
 *         {
 *             issuerName: "sesamy",
 *             keyId: process.env.SESAMY_ISSUER_KEY_ID!,
 *             publicKeyPem: process.env.SESAMY_ISSUER_PUBLIC_KEY!,
 *         },
 *     ],
 * });
 *
 * const { markup } = await publisher.render({
 *     resourceId: "article-123",
 *     data: { entitlementScopes: ["sid:acme-plus-monthly"] },
 *     items: [{ name: "bodytext", value: "<p>Premium article body</p>", accessGroups: ["premium"] }],
 * });
 * ```
 */

// ============================================================================
// DCA v1 publisher
// ============================================================================

export {
    createDcaPublisher,
    type DcaPublisher,
    type DcaPublisherConfig,
    type DcaIssuerConfig,
    type DcaIssuerAlgorithm,
    type DcaRenderInput,
    type DcaRenderItem,
    type DcaRenderOutput,
    type DcaResourceData,
    type DcaShareGrantInput,
    type DcaData,
} from "./dca-publisher";

// ============================================================================
// DCA JWKS (issuer public key resolution via .well-known)
// ============================================================================

export {
    fetchJwks,
    refreshJwks,
    getActiveIssuerKeys,
    selectActiveKeys,
    selectActivePublisherKeys,
    resolvePublisherKey,
    clearJwksCache,
    type Jwk,
    type JwksDocument,
    type ResolvedIssuerKey,
    type ResolvedPublisherKey,
    type DcaJwksCache,
    type DcaJwksCacheEntry,
    type DcaJwksOptions,
    type DcaWrapAlgorithm,
} from "./dca-jwks";

export {
    buildPublisherJwk,
    buildPublisherJwksDocument,
    type PublisherJwkInput,
} from "./dca-publisher-jwks";

// ============================================================================
// Key generation, import and PEM helpers
// ============================================================================

export {
    generateEcdhP256KeyPair,
    generateEcdsaP256KeyPair,
    exportP256KeyPairPem,
    importEcdhP256PublicKey,
    importEcdhP256PrivateKey,
    importEcdsaP256PrivateKey,
    importEcdsaP256PublicKey,
    importEcdsaP256PublicKeyFromJwk,
    exportEcdsaP256PublicKeyAsJwk,
    importRsaPublicKey,
    importRsaPrivateKey,
    parsePem,
    toBase64Url,
    fromBase64Url,
    toBase64,
    fromBase64,
    type WebCryptoKey,
} from "./web-crypto";
