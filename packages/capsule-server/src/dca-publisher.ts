/**
 * DCA v1 publisher.
 *
 * A thin adapter over the vendored DCA reference publisher (src/vendor/dca/).
 * It imports the configured keys, builds the reference publisher, and maps
 * render inputs and outputs. Every protocol rule (sealing, signing, envelopes,
 * markup, input admission) is the reference's.
 *
 * Period keys come from the canonical chain-key construction over
 * `periodKeySecret`, so every node holding the same secret and period length
 * derives the same period key for an (accessGroup, period). The publisher
 * hands issuers period keys only: it never emits chain keys or
 * `periodGeometry`, so an issuer with no extensions opens the output.
 */

import {
    createPublisher,
    type DcaData,
    type IssuerConfig,
    type PublishItem,
} from "./vendor/dca/integration-publisher/createPublisher.js";
import { writeMarkupDelivery } from "./vendor/dca/adapter-publisher/writeMarkupDelivery.js";
import { periodFamilyGeneration } from "./vendor/dca/extensions/chain-keys/core-shared--publisher-issuer/periodFamilyGeneration.js";
import { periodKeySupplyFor } from "./vendor/dca/extensions/chain-keys/core-publisher/periodKeySupplyFor.js";
import { mintSignedRecipientGrant } from "./vendor/dca/extensions/recipient-grant/signedGrant.js";
import {
    fromBase64Url,
    importEcdhP256PublicKey,
    importEcdsaP256PrivateKey,
    importRsaPublicKey,
    parsePem,
    type WebCryptoKey,
} from "./web-crypto";

export type { DcaData };

/**
 * Caps on one issuer's unlock request, which the publisher checks each page
 * against. The issuer must accept at least these. Omitted members keep the
 * reference defaults: 16 entries, 4 per access group, 65536 body bytes.
 */
export interface DcaIssuerLimits {
    /** Sealed keys in this issuer's block: one per item plus two per access group. */
    maxEntries?: number;
    /** Sealed period keys per access group. */
    maxEntriesPerGroup?: number;
    /** Serialized unlock request size in bytes. */
    maxBodyBytes?: number;
}

/** One issuer this publisher seals keys for. Exchanged out of band. */
export interface DcaIssuerConfig {
    /** The issuer's name, as the issuer operates under it (e.g. "sesamy"). */
    issuerName: string;
    /** The id of the issuer's opening key; travels as the issuer block's `keyId`. */
    keyId: string;
    /** The issuer's public key, SPKI PEM: ECDH P-256 or RSA (2048 bits or more). */
    publicKeyPem: string;
    limits?: DcaIssuerLimits;
}

export interface DcaPublisherConfig {
    /** Canonical https origin of the publisher site, e.g. "https://www.acme-news.example". */
    origin: string;
    /** ES256 (ECDSA P-256) private key, PKCS8 PEM. Signs resourceJWTs and share grants. */
    signingKeyPem: string;
    /** The `kid` header of every resourceJWT and share grant. */
    signingKid: string;
    /**
     * 32 random bytes, base64 or base64url. Publisher-only: period keys are
     * derived from it. Required when any item names accessGroups. Unique to
     * this site, and the same on every node that renders for it.
     */
    periodKeySecret?: string;
    /** Period length in minutes; divides 1440, at least 5. Default 60. Same on every node. */
    periodMinutes?: number;
    /** Every issuer gets every item's content key and every access group's period keys. */
    issuers: DcaIssuerConfig[];
}

export type DcaRenderItem =
    | {
          /** The item's contentName. */
          name: string;
          value: string;
          /** Default "text/html". */
          contentType?: string;
          /** Groups whose period keys also wrap this item's content key. */
          accessGroups?: string[];
      }
    | {
          name: string;
          value: Uint8Array;
          contentType: string;
          accessGroups?: string[];
      };

/**
 * Publisher-signed resource data, passed through unchanged. The listed
 * members are the ones Sesamy's issuer is going to read; they are checked
 * when present.
 */
export interface DcaResourceData {
    /** Passes (e.g. "sid:acme-plus-monthly") that open the article. */
    entitlementScopes?: string[];
    /** The paywall that applies when the reader has no entitlement; an https URL. */
    paywallUrl?: string;
    /** The canonical article URL; an https URL. */
    resourceUrl?: string;
    [member: string]: unknown;
}

export interface DcaRenderInput {
    resourceId: string;
    /** A plain JSON object, signed into the resourceJWT as `data`. */
    data: DcaResourceData;
    items: DcaRenderItem[];
}

export interface DcaRenderOutput {
    dcaData: DcaData;
    /** base64url ciphertext per contentName. */
    sealedContent: Record<string, string>;
    /** The `dca-data` and `dca-sealed-content` script carriers, ready to embed. */
    markup: string;
}

export interface DcaShareGrantInput {
    resourceId: string;
    /** 1 to 64 distinct contentNames the grant opens. */
    contentNames: string[];
    /** Lifetime in whole seconds from now. Give this or `expiresAt`. */
    expiresInSeconds?: number;
    /** Expiry instant, in the future. Give this or `expiresInSeconds`. */
    expiresAt?: Date;
    /** The grant is not valid before this instant (`nbf`). */
    notBefore?: Date;
    /** The issuing authority namespace (`iss`); must match the issuer's onboarding. */
    issuingAuthority?: string;
    /** The logical relying application(s) (`aud`). */
    audience?: string | string[];
}

export interface DcaPublisher {
    render(input: DcaRenderInput): Promise<DcaRenderOutput>;
    /**
     * Mint a `dca-share+jwt` recipient grant. The caller must already have
     * authorized sharing this resource and these items for this lifetime.
     */
    createShareGrant(input: DcaShareGrantInput): Promise<string>;
}

/** Fixed time and entropy, for reproducing test vectors only. */
export interface DcaTestSources {
    clock?: { now(): Date };
    random?: { bytes(n: number): Uint8Array };
}

const PERIOD_KEY_SECRET_BYTES = 32;
// The reference's RSA-OAEP floor (keySealing.js), checked at configuration.
const RSA_MIN_MODULUS_BITS = 2048;
// One chain window per UTC day. Fixed, because it enters every period key:
// changing it, like changing the secret or periodMinutes, starts a new
// generation whose keys differ from the old ones.
const CHAINS_PER_DAY = 1;

function fail(message: string): never {
    throw new Error(`createDcaPublisher: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isHttpsUrl(value: unknown): boolean {
    if (typeof value !== "string") return false;
    try {
        return new URL(value).protocol === "https:";
    } catch {
        return false;
    }
}

// The reference sees only the bytes, so it cannot name the option.
function decodePeriodKeySecret(secret: string): Uint8Array {
    if (typeof secret !== "string" || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(secret)) {
        fail("periodKeySecret must be a base64 or base64url string");
    }
    const bytes = fromBase64Url(secret.replace(/=+$/, ""));
    if (bytes.length !== PERIOD_KEY_SECRET_BYTES) {
        fail(`periodKeySecret must decode to exactly ${PERIOD_KEY_SECRET_BYTES} bytes, got ${bytes.length}`);
    }
    return bytes;
}

// The algorithm is the key's: ECDH P-256 or RSA-OAEP, read from the SPKI.
async function importIssuerKey(issuer: DcaIssuerConfig): Promise<IssuerConfig> {
    let der: Uint8Array;
    try {
        der = parsePem(issuer.publicKeyPem);
    } catch {
        return fail(`issuer "${issuer.issuerName}" publicKeyPem is not a PEM string`);
    }
    const candidates = [
        ["ecdh-p256", importEcdhP256PublicKey],
        ["rsa-oaep", importRsaPublicKey],
    ] as const;
    for (const [algorithm, importKey] of candidates) {
        let publicKey: WebCryptoKey;
        try {
            publicKey = await importKey(der);
        } catch {
            continue; // try the next algorithm
        }
        // The reference only refuses a short RSA key when it first seals to it,
        // i.e. on every render; refuse it here with the configuration errors.
        const modulusLength = (publicKey.algorithm as { modulusLength?: number }).modulusLength;
        if (algorithm === "rsa-oaep" && !(Number(modulusLength) >= RSA_MIN_MODULUS_BITS)) {
            return fail(
                `issuer "${issuer.issuerName}" publicKeyPem is an RSA key of ${modulusLength} bits; ` +
                    `at least ${RSA_MIN_MODULUS_BITS} are required`,
            );
        }
        return {
            issuerName: issuer.issuerName,
            keyId: issuer.keyId,
            algorithm,
            publicKey,
            ...(issuer.limits !== undefined ? { limits: issuer.limits } : {}),
        };
    }
    return fail(`issuer "${issuer.issuerName}" publicKeyPem is not an ECDH P-256 or RSA SPKI public key`);
}

// The reference admits any plain JSON object; check the members Sesamy reads.
function checkSesamyData(data: Record<string, unknown>): void {
    const scopes = data.entitlementScopes;
    if (
        scopes !== undefined &&
        !(Array.isArray(scopes) && scopes.every((scope) => typeof scope === "string" && scope.length > 0))
    ) {
        throw new Error("render: data.entitlementScopes must be a list of non-empty strings");
    }
    for (const member of ["paywallUrl", "resourceUrl"]) {
        if (data[member] !== undefined && !isHttpsUrl(data[member])) {
            throw new Error(`render: data.${member} must be an absolute https URL`);
        }
    }
}

/** Create a DCA v1 publisher. Every configuration and key error rejects here. */
export function createDcaPublisher(config: DcaPublisherConfig): Promise<DcaPublisher> {
    return createDcaPublisherWithSources(config, {});
}

/**
 * createDcaPublisher with a fixed clock and random stream. For reproducing
 * test vectors only; not exported from the package.
 */
export async function createDcaPublisherWithSources(
    config: DcaPublisherConfig,
    sources: DcaTestSources,
): Promise<DcaPublisher> {
    if (!isRecord(config)) fail("takes one configuration object");
    const { origin, signingKeyPem, signingKid, periodKeySecret, periodMinutes = 60, issuers } = config;
    // The reference would only say it omits signingKid instead of setting it.
    if (typeof signingKid !== "string" || signingKid.length === 0) fail("signingKid is required");
    let signingKey: WebCryptoKey;
    try {
        signingKey = await importEcdsaP256PrivateKey(signingKeyPem);
    } catch {
        fail("signingKeyPem is not an ES256 (ECDSA P-256) PKCS8 private key");
    }
    const periodKeySupply =
        periodKeySecret === undefined
            ? undefined
            : periodKeySupplyFor(
                  periodFamilyGeneration({
                      keyDerivationSecret: decodePeriodKeySecret(periodKeySecret),
                      geometry: { chainsPerDay: CHAINS_PER_DAY, periodMinutes },
                  }),
              );
    const clock = sources.clock ?? { now: () => new Date() };
    const { publish } = createPublisher({
        origin,
        clock,
        random: sources.random ?? {
            bytes: (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
        },
        signingKeys: { [signingKid]: signingKey },
        signingKid,
        issuers: await Promise.all((issuers ?? []).map(importIssuerKey)),
        // The reference has no default scope: name each issuer's supply.
        // Every issuer gets every item's content key and every group's period keys.
        issuerSupplyPlanFor: (_issuer, render) => ({
            contentKeyNames: [...render.contentNames],
            suppliedAccessGroups: [...render.accessGroups],
        }),
        ...(periodKeySupply ? { periodKeySupply } : {}),
        period: { length: periodMinutes },
    });

    return {
        async render(input) {
            const { resourceId, data, items } = input;
            if (isRecord(data)) checkSesamyData(data);
            const publishItems = Array.isArray(items)
                ? items.map((item) =>
                      isRecord(item) && item.contentType === undefined && typeof item.value === "string"
                          ? { ...item, contentType: "text/html" }
                          : item,
                  )
                : items;
            const rendered = await publish({ resourceId, data, items: publishItems as PublishItem[] });
            return {
                dcaData: rendered.dcaData,
                sealedContent: rendered.sealedContent,
                markup: writeMarkupDelivery(rendered),
            };
        },

        async createShareGrant(input) {
            const { resourceId, contentNames, expiresInSeconds, expiresAt, notBefore, issuingAuthority, audience } =
                input;
            const now = clock.now().getTime();
            const iat = Math.floor(now / 1000);
            let exp: number;
            if (expiresInSeconds !== undefined && expiresAt === undefined) {
                if (!Number.isSafeInteger(expiresInSeconds) || expiresInSeconds <= 0) {
                    throw new Error("createShareGrant: expiresInSeconds must be a positive whole number");
                }
                exp = iat + expiresInSeconds;
            } else if (expiresAt !== undefined && expiresInSeconds === undefined) {
                if (!(expiresAt instanceof Date) || !(expiresAt.getTime() > now)) {
                    throw new Error("createShareGrant: expiresAt must be a Date in the future");
                }
                exp = Math.floor(expiresAt.getTime() / 1000);
            } else {
                throw new Error("createShareGrant: give exactly one of expiresInSeconds or expiresAt");
            }
            const claims = {
                publisher: origin,
                sub: resourceId,
                contentNames,
                iat,
                exp,
                ...(notBefore !== undefined ? { nbf: Math.floor(notBefore.getTime() / 1000) } : {}),
                ...(issuingAuthority !== undefined ? { iss: issuingAuthority } : {}),
                ...(audience !== undefined ? { aud: audience } : {}),
            };
            return mintSignedRecipientGrant({
                request: claims,
                authorize: (authorized) => authorized,
                signer: { kid: signingKid, alg: "ES256", key: signingKey },
            });
        },
    };
}
