/**
 * DCA v1 publisher.
 *
 * A thin adapter over the vendored DCA reference publisher (src/vendor/dca/).
 * It imports the configured keys, builds the reference publisher once, and
 * maps render inputs and outputs. Every protocol rule (sealing, signing,
 * envelopes, markup) is the reference's.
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
    type PeriodKeySupply,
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

/** The envelope algorithm an issuer's opening key uses. */
export type DcaIssuerAlgorithm = "ecdh-p256" | "rsa-oaep";

/** One issuer this publisher seals keys for. Exchanged out of band. */
export interface DcaIssuerConfig {
    /** The issuer's name, as the issuer operates under it (e.g. "sesamy"). */
    issuerName: string;
    /** The id of the issuer's opening key; travels as the issuer block's `keyId`. */
    keyId: string;
    /** The issuer's public key, SPKI PEM: ECDH P-256 or RSA (2048 bits or more). */
    publicKeyPem: string;
    /** Inferred from the PEM when omitted. */
    algorithm?: DcaIssuerAlgorithm;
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
     * derived from it. Required when any item names accessGroups. Must be the
     * same on every node that renders for this site.
     */
    periodKeySecret?: string;
    /** Period length in minutes; divides 1440, at least 5. Default 60. Same on every node. */
    periodMinutes?: number;
    /** Every issuer gets every item's content key and every access group's period keys. */
    issuers: DcaIssuerConfig[];
    /** Test-only: a fixed clock to reproduce vectors. Production uses the real clock. */
    clock?: { now(): Date };
    /** Test-only: a fixed byte stream to reproduce vectors. Production uses crypto.getRandomValues. */
    random?: { bytes(n: number): Uint8Array };
}

export interface DcaRenderItem {
    /** The item's contentName. */
    name: string;
    value: string | Uint8Array;
    /** Default "text/html". */
    contentType?: string;
    /** Groups whose period keys also wrap this item's content key. */
    accessGroups?: string[];
}

/**
 * Publisher-signed resource data. Passed through unchanged. Sesamy's issuer
 * reads these members.
 */
export interface DcaResourceData {
    /** Passes (e.g. "sid:acme-plus-monthly") that open the article. */
    entitlementScopes?: string[];
    /** The paywall that applies when the reader has no entitlement. */
    paywallUrl?: string;
    /** The canonical article URL. */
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
    /** Lifetime in seconds from now. Give this or `expiresAt`. */
    expiresInSeconds?: number;
    /** Expiry instant. Give this or `expiresInSeconds`. */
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

const DEFAULT_PERIOD_MINUTES = 60;
const PERIOD_KEY_SECRET_BYTES = 32;
// One chain window per UTC day. Fixed, because it enters every period key:
// changing it, like changing the secret or periodMinutes, starts a new
// generation whose keys differ from the old ones.
const CHAINS_PER_DAY = 1;
const ITEM_MEMBERS = ["name", "value", "contentType", "accessGroups"];

function fail(message: string): never {
    throw new Error(`createDcaPublisher: ${message}`);
}

function nonEmptyString(value: unknown): value is string {
    return typeof value === "string" && value.length > 0;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}

function decodePeriodKeySecret(secret: unknown): Uint8Array {
    if (typeof secret !== "string" || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(secret)) {
        fail("periodKeySecret must be a base64 or base64url string");
    }
    const bytes = fromBase64Url(secret.replace(/=+$/, ""));
    if (bytes.length !== PERIOD_KEY_SECRET_BYTES) {
        fail(
            `periodKeySecret must decode to exactly ${PERIOD_KEY_SECRET_BYTES} bytes, got ${bytes.length}`,
        );
    }
    return bytes;
}

async function importIssuerKey(issuer: DcaIssuerConfig): Promise<IssuerConfig> {
    const der = parsePem(issuer.publicKeyPem);
    const imports: Record<DcaIssuerAlgorithm, (key: Uint8Array) => Promise<WebCryptoKey>> = {
        "ecdh-p256": importEcdhP256PublicKey,
        "rsa-oaep": importRsaPublicKey,
    };
    const candidates: DcaIssuerAlgorithm[] = issuer.algorithm
        ? [issuer.algorithm]
        : ["ecdh-p256", "rsa-oaep"];
    for (const algorithm of candidates) {
        try {
            const publicKey = await imports[algorithm](der);
            return { issuerName: issuer.issuerName, keyId: issuer.keyId, algorithm, publicKey };
        } catch {
            // try the next candidate
        }
    }
    return fail(
        `issuer "${issuer.issuerName}" publicKeyPem is not an ${candidates.join(" or ")} SPKI public key`,
    );
}

function publishItem(item: DcaRenderItem): PublishItem {
    if (!isPlainObject(item)) throw new Error("render: each item is an object");
    for (const member of Object.keys(item)) {
        if (!ITEM_MEMBERS.includes(member)) {
            throw new Error(`render: item "${item.name}" has no member ${member}`);
        }
    }
    const { name, value, contentType = "text/html", accessGroups } = item;
    return {
        name,
        value,
        contentType,
        ...(accessGroups !== undefined ? { accessGroups: [...accessGroups] } : {}),
    } as PublishItem;
}

/** Create a DCA v1 publisher. Synchronous config errors throw here; key errors at first use. */
export function createDcaPublisher(config: DcaPublisherConfig): DcaPublisher {
    if (!isPlainObject(config)) fail("takes one configuration object");
    const { origin, signingKeyPem, signingKid, periodKeySecret, issuers } = config;
    if (!nonEmptyString(origin)) fail("origin is required");
    if (!nonEmptyString(signingKeyPem)) fail("signingKeyPem is required");
    if (!nonEmptyString(signingKid)) fail("signingKid is required");
    const periodMinutes = config.periodMinutes ?? DEFAULT_PERIOD_MINUTES;
    if (!Number.isInteger(periodMinutes) || periodMinutes <= 0 || 1440 % periodMinutes !== 0) {
        fail(`periodMinutes must be a whole number of minutes that divides 1440, got ${periodMinutes}`);
    }
    if (!Array.isArray(issuers) || issuers.length === 0) fail("issuers must list at least one issuer");
    for (const issuer of issuers) {
        if (
            !isPlainObject(issuer) ||
            !nonEmptyString(issuer.issuerName) ||
            !nonEmptyString(issuer.keyId) ||
            !nonEmptyString(issuer.publicKeyPem)
        ) {
            fail("each issuer needs issuerName, keyId and publicKeyPem");
        }
        if (issuer.algorithm !== undefined && issuer.algorithm !== "ecdh-p256" && issuer.algorithm !== "rsa-oaep") {
            fail(`issuer "${issuer.issuerName}" algorithm must be "ecdh-p256" or "rsa-oaep"`);
        }
    }

    const periodKeySupply: PeriodKeySupply | undefined =
        periodKeySecret === undefined
            ? undefined
            : periodKeySupplyFor(
                  periodFamilyGeneration({
                      keyDerivationSecret: decodePeriodKeySecret(periodKeySecret),
                      geometry: { chainsPerDay: CHAINS_PER_DAY, periodMinutes },
                  }),
              );
    const clock = config.clock ?? { now: () => new Date() };
    const random = config.random ?? {
        bytes: (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
    };

    let ready:
        | Promise<{ publish: ReturnType<typeof createPublisher>["publish"]; signingKey: WebCryptoKey }>
        | undefined;

    async function build() {
        let signingKey: WebCryptoKey;
        try {
            signingKey = await importEcdsaP256PrivateKey(signingKeyPem);
        } catch {
            fail("signingKeyPem is not an ES256 (ECDSA P-256) PKCS8 private key");
        }
        const issuerConfigs = await Promise.all(issuers.map(importIssuerKey));
        const publisher = createPublisher({
            origin,
            clock,
            random,
            signingKeys: { [signingKid]: signingKey },
            signingKid,
            issuers: issuerConfigs,
            // The reference has no default scope: name each issuer's supply.
            // Every issuer gets every item's content key and every group's period keys.
            issuerSupplyPlanFor: (_issuer, render) => ({
                contentKeyNames: [...render.contentNames],
                suppliedAccessGroups: [...render.accessGroups],
            }),
            ...(periodKeySupply ? { periodKeySupply } : {}),
            period: { length: periodMinutes },
        });
        return { publish: publisher.publish, signingKey };
    }

    function init() {
        ready ??= build();
        return ready;
    }

    return {
        async render(input) {
            if (!isPlainObject(input)) throw new Error("render: takes { resourceId, data, items }");
            const { resourceId, data, items } = input;
            if (!isPlainObject(data)) throw new Error("render: data must be a plain JSON object");
            if (!Array.isArray(items)) throw new Error("render: items must be a list");
            const publishItems = items.map(publishItem);
            if (!periodKeySupply) {
                const grouped = publishItems.find((item) => item.accessGroups?.length);
                if (grouped) {
                    throw new Error(
                        `render: item "${grouped.name}" names accessGroups, which needs a periodKeySecret`,
                    );
                }
            }
            const { publish } = await init();
            const rendered = await publish({ resourceId, data, items: publishItems });
            return {
                dcaData: rendered.dcaData,
                sealedContent: rendered.sealedContent,
                markup: writeMarkupDelivery(rendered),
            };
        },

        async createShareGrant(input) {
            if (!isPlainObject(input)) throw new Error("createShareGrant: takes one input object");
            const { resourceId, contentNames, expiresInSeconds, expiresAt, notBefore, issuingAuthority, audience } =
                input;
            if ((expiresInSeconds === undefined) === (expiresAt === undefined)) {
                throw new Error("createShareGrant: give exactly one of expiresInSeconds or expiresAt");
            }
            const { signingKey } = await init();
            const iat = Math.floor(clock.now().getTime() / 1000);
            const exp =
                expiresAt !== undefined ? Math.floor(expiresAt.getTime() / 1000) : iat + Number(expiresInSeconds);
            const claims = {
                publisher: origin,
                sub: resourceId,
                contentNames: Array.isArray(contentNames) ? [...contentNames] : contentNames,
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
