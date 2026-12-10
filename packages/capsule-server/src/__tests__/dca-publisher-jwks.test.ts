/**
 * DCA publisher-JWKS tests — issuers resolve publisher signing keys via JWKS.
 *
 * These tests stub globalThis.fetch so JWKS documents can be served
 * deterministically, without network I/O.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

import { createDcaPublisher } from "../dca-publisher";
import {
    buildPublisherJwk,
    buildPublisherJwksDocument,
} from "../dca-publisher-jwks";
import {
    clearJwksCache,
    selectActivePublisherKeys,
    resolvePublisherKey,
    type JwksDocument,
} from "../dca-jwks";
import {
    generateEcdhP256KeyPair,
    generateEcdsaP256KeyPair,
    exportP256KeyPairPem,
} from "../web-crypto";
import { decodeJwt, unlockWith } from "./support/dca-v1";

const PUBLISHER_ORIGIN = "https://www.acme-news.example";
const PUBLISHER_JWKS_URL = "https://www.acme-news.example/.well-known/dca-publishers.json";

interface PublisherBundle {
    kid: string;
    privateKeyPem: string;
    publicKeyPem: string;
}

async function makePublisherBundle(kid: string): Promise<PublisherBundle> {
    const pair = await generateEcdsaP256KeyPair();
    const { privateKeyPem, publicKeyPem } = await exportP256KeyPairPem(
        pair.privateKey,
        pair.publicKey,
    );
    return { kid, privateKeyPem, publicKeyPem };
}

interface IssuerBundle {
    keyId: string;
    privateKeyPem: string;
    publicKeyPem: string;
}

async function makeIssuerBundle(keyId: string): Promise<IssuerBundle> {
    const pair = await generateEcdhP256KeyPair();
    const { privateKeyPem, publicKeyPem } = await exportP256KeyPairPem(
        pair.privateKey,
        pair.publicKey,
    );
    return { keyId, privateKeyPem, publicKeyPem };
}

function stubJwksFetch(
    url: string,
    jwks: JwksDocument | (() => JwksDocument | Promise<JwksDocument>),
    init?: { cacheControl?: string; status?: number },
): { calls: () => number } {
    let calls = 0;
    globalThis.fetch = vi.fn(async (input: string | URL) => {
        const requested = typeof input === "string" ? input : input.toString();
        if (requested !== url) {
            throw new Error(`Unexpected fetch(${requested}) — test only stubs ${url}`);
        }
        calls += 1;
        const body = typeof jwks === "function" ? await jwks() : jwks;
        return new Response(JSON.stringify(body), {
            status: init?.status ?? 200,
            headers: init?.cacheControl
                ? { "Cache-Control": init.cacheControl, "Content-Type": "application/json" }
                : { "Content-Type": "application/json" },
        }) as unknown as Response;
    }) as typeof globalThis.fetch;
    return { calls: () => calls };
}

let origFetch: typeof globalThis.fetch;

beforeEach(() => {
    origFetch = globalThis.fetch;
    clearJwksCache();
});

afterEach(() => {
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
});

// ============================================================================
// buildPublisherJwk / buildPublisherJwksDocument
// ============================================================================

describe("buildPublisherJwk", () => {
    it("produces a JWK with ES256 metadata from a publisher public key", async () => {
        const pub = await makePublisherBundle("sig-1");
        const jwk = await buildPublisherJwk({
            publicKeyPem: pub.publicKeyPem,
            kid: pub.kid,
        });

        expect(jwk).toMatchObject({
            kty: "EC",
            crv: "P-256",
            use: "sig",
            alg: "ES256",
            kid: "sig-1",
        });
        expect(typeof jwk.x).toBe("string");
        expect(typeof jwk.y).toBe("string");
        // Must not contain private components
        expect((jwk as Record<string, unknown>).d).toBeUndefined();
    });

    it("honors status=retired", async () => {
        const pub = await makePublisherBundle("sig-old");
        const jwk = await buildPublisherJwk({
            publicKeyPem: pub.publicKeyPem,
            kid: pub.kid,
            status: "retired",
        });
        expect(jwk.status).toBe("retired");
    });

    it("rejects empty kid or PEM", async () => {
        const pub = await makePublisherBundle("sig-1");
        await expect(buildPublisherJwk({ publicKeyPem: "", kid: pub.kid })).rejects.toThrow();
        await expect(buildPublisherJwk({ publicKeyPem: pub.publicKeyPem, kid: "" })).rejects.toThrow();
    });
});

describe("buildPublisherJwksDocument", () => {
    it("assembles multiple JWKs into a standard JWKS document", async () => {
        const a = await makePublisherBundle("sig-a");
        const b = await makePublisherBundle("sig-b");
        const doc = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
            { publicKeyPem: b.publicKeyPem, kid: b.kid, status: "retired" },
        ]);

        expect(doc.keys).toHaveLength(2);
        expect(doc.keys[0].kid).toBe("sig-a");
        expect(doc.keys[1].kid).toBe("sig-b");
        expect(doc.keys[1].status).toBe("retired");
    });

    it("rejects empty input", async () => {
        await expect(buildPublisherJwksDocument([])).rejects.toThrow();
    });

    it("rejects duplicate kids", async () => {
        const a = await makePublisherBundle("sig-a");
        await expect(
            buildPublisherJwksDocument([
                { publicKeyPem: a.publicKeyPem, kid: "dup" },
                { publicKeyPem: a.publicKeyPem, kid: "dup" },
            ]),
        ).rejects.toThrow(/duplicate kid/i);
    });
});

// ============================================================================
// selectActivePublisherKeys
// ============================================================================

describe("selectActivePublisherKeys", () => {
    it("accepts sig-use EC P-256 keys", async () => {
        const a = await makePublisherBundle("sig-a");
        const doc = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
        ]);
        expect(selectActivePublisherKeys(doc)).toHaveLength(1);
    });

    it("excludes retired, enc-use, and non-EC keys", async () => {
        const a = await makePublisherBundle("sig-a");
        const base = await buildPublisherJwk({ publicKeyPem: a.publicKeyPem, kid: "active" });
        const retired = await buildPublisherJwk({
            publicKeyPem: a.publicKeyPem,
            kid: "retired",
            status: "retired",
        });
        const encUse = { ...base, kid: "enc-use", use: "enc" };
        const rsa = { kty: "RSA", kid: "rsa", n: "x", e: "AQAB", use: "sig" } as const;
        const active = selectActivePublisherKeys({
            keys: [base, retired, encUse, rsa],
        });
        expect(active.map((k) => k.kid)).toEqual(["active"]);
    });
});

// ============================================================================
// resolvePublisherKey
// ============================================================================

describe("resolvePublisherKey", () => {
    it("returns the key matching the requested kid", async () => {
        const a = await makePublisherBundle("sig-a");
        const b = await makePublisherBundle("sig-b");
        const doc = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
            { publicKeyPem: b.publicKeyPem, kid: b.kid },
        ]);
        stubJwksFetch(PUBLISHER_JWKS_URL, doc);

        const resolved = await resolvePublisherKey(PUBLISHER_JWKS_URL, "sig-b");
        expect(resolved.kid).toBe("sig-b");
    });

    it("force-refreshes on unknown kid before failing", async () => {
        const a = await makePublisherBundle("sig-a");
        const b = await makePublisherBundle("sig-b");
        let current: JwksDocument = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
        ]);
        const { calls } = stubJwksFetch(PUBLISHER_JWKS_URL, () => current, {
            cacheControl: "max-age=3600",
        });

        // First fetch populates cache.
        const first = await resolvePublisherKey(PUBLISHER_JWKS_URL, "sig-a");
        expect(first.kid).toBe("sig-a");
        expect(calls()).toBe(1);

        // Rotate: cache still has old doc, but upstream now has the new key.
        current = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
            { publicKeyPem: b.publicKeyPem, kid: b.kid },
        ]);

        const second = await resolvePublisherKey(PUBLISHER_JWKS_URL, "sig-b");
        expect(second.kid).toBe("sig-b");
        // One extra fetch: the force-refresh after the initial cache-miss-on-kid.
        expect(calls()).toBe(2);
    });

    it("throws when the kid is not in the JWKS even after refresh", async () => {
        const a = await makePublisherBundle("sig-a");
        const doc = await buildPublisherJwksDocument([
            { publicKeyPem: a.publicKeyPem, kid: a.kid },
        ]);
        stubJwksFetch(PUBLISHER_JWKS_URL, doc);
        await expect(
            resolvePublisherKey(PUBLISHER_JWKS_URL, "missing"),
        ).rejects.toThrow(/no active signing key with kid="missing"/);
    });
});

// ============================================================================
// End-to-end: v1 resourceJWT kid → publisher JWKS → reference issuer verify
// ============================================================================

/**
 * Render with the v1 publisher, resolve the verify key the way an issuer
 * does (by the resourceJWT header kid, from the publisher JWKS), and ask the
 * reference issuer to open the page under that key.
 */
async function renderAndUnlock(signer: PublisherBundle): Promise<{ status: number; code?: string }> {
    const issuer = await makeIssuerBundle("iss-1");
    const publisher = await createDcaPublisher({
        origin: PUBLISHER_ORIGIN,
        signingKeyPem: signer.privateKeyPem,
        signingKid: signer.kid,
        issuers: [{ issuerName: "sesamy", keyId: issuer.keyId, publicKeyPem: issuer.publicKeyPem }],
    });
    const { dcaData } = await publisher.render({
        resourceId: "article-123",
        data: {},
        items: [{ name: "bodytext", value: "<p>secret</p>" }],
    });
    const { kid } = decodeJwt(dcaData.resourceJWT).header;
    const resolved = await resolvePublisherKey(PUBLISHER_JWKS_URL, kid);
    const result = await unlockWith({
        dcaData,
        issuerName: "sesamy",
        publisherPublicKey: resolved.key,
        kid,
        openingKey: { keyId: issuer.keyId, algorithm: "ecdh-p256", privateKeyPem: issuer.privateKeyPem },
        grant: { contentNames: ["bodytext"] },
    });
    return { status: result.response.status, code: result.code };
}

describe("publisher JWKS end-to-end", () => {
    it("the resourceJWT kid selects the publisher JWKS key that verifies it", async () => {
        const pub = await makePublisherBundle("sig-1");
        stubJwksFetch(
            PUBLISHER_JWKS_URL,
            await buildPublisherJwksDocument([{ publicKeyPem: pub.publicKeyPem, kid: pub.kid }]),
        );
        expect(await renderAndUnlock(pub)).toEqual({ status: 200, code: undefined });
    });

    it("picks the signing key's kid when the JWKS has two active keys", async () => {
        const oldKey = await makePublisherBundle("sig-old");
        const newKey = await makePublisherBundle("sig-new");
        stubJwksFetch(
            PUBLISHER_JWKS_URL,
            await buildPublisherJwksDocument([
                { publicKeyPem: oldKey.publicKeyPem, kid: oldKey.kid },
                { publicKeyPem: newKey.publicKeyPem, kid: newKey.kid },
            ]),
        );
        expect(await renderAndUnlock(newKey)).toEqual({ status: 200, code: undefined });
    });

    it("force-refreshes the JWKS on an unknown kid (publisher rotated)", async () => {
        const oldKey = await makePublisherBundle("sig-old");
        const newKey = await makePublisherBundle("sig-new");
        let current = await buildPublisherJwksDocument([
            { publicKeyPem: oldKey.publicKeyPem, kid: oldKey.kid },
        ]);
        const { calls } = stubJwksFetch(PUBLISHER_JWKS_URL, () => current, {
            cacheControl: "max-age=3600",
        });
        await resolvePublisherKey(PUBLISHER_JWKS_URL, oldKey.kid);
        expect(calls()).toBe(1);

        current = await buildPublisherJwksDocument([
            { publicKeyPem: newKey.publicKeyPem, kid: newKey.kid },
        ]);
        expect(await renderAndUnlock(newKey)).toEqual({ status: 200, code: undefined });
        expect(calls()).toBeGreaterThanOrEqual(2);
    });

    it("the issuer refuses when the JWKS key under that kid is not the signer's", async () => {
        const signer = await makePublisherBundle("sig-1");
        const other = await makePublisherBundle("sig-1");
        stubJwksFetch(
            PUBLISHER_JWKS_URL,
            await buildPublisherJwksDocument([{ publicKeyPem: other.publicKeyPem, kid: "sig-1" }]),
        );
        const result = await renderAndUnlock(signer);
        expect(result.status).not.toBe(200);
        expect(result.code).toBeDefined();
    });
});
