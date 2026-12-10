/**
 * createDcaPublisher configuration and render input validation. Structural
 * errors throw at createDcaPublisher; key material is imported, and the
 * reference publisher built, at first use, so key and origin errors reject
 * the first render or share grant.
 */

import { describe, it, expect, beforeAll } from "vitest";

import { createDcaPublisher, type DcaPublisherConfig } from "../dca-publisher";
import { ecdhPair, ecdsaPair, issuedKeys, rsaPair, toB64u, toHex, unlockWith, type PemPair } from "./support/dca-v1";

const ORIGIN = "https://www.acme-news.example";

let signer: PemPair;
let issuer: PemPair;

beforeAll(async () => {
    [signer, issuer] = await Promise.all([ecdsaPair(), ecdhPair()]);
});

function config(overrides: Partial<DcaPublisherConfig> = {}): DcaPublisherConfig {
    return {
        origin: ORIGIN,
        signingKeyPem: signer.privateKeyPem,
        signingKid: "sign-1",
        periodKeySecret: toB64u(new Uint8Array(32).fill(1)),
        issuers: [{ issuerName: "sesamy", keyId: "enc-1", publicKeyPem: issuer.publicKeyPem }],
        ...overrides,
    };
}

const ITEM = { name: "bodytext", value: "<p>x</p>" };

function render(cfg: DcaPublisherConfig, items: any[] = [ITEM], ...data: any[]) {
    return createDcaPublisher(cfg).render({ resourceId: "article-123", data: data.length ? data[0] : {}, items });
}

describe("createDcaPublisher refuses a bad configuration up front", () => {
    it("origin, signing key and kid are required", () => {
        expect(() => createDcaPublisher(config({ origin: undefined as any }))).toThrow(/origin is required/);
        expect(() => createDcaPublisher(config({ origin: "" }))).toThrow(/origin is required/);
        expect(() => createDcaPublisher(config({ signingKeyPem: undefined as any }))).toThrow(/signingKeyPem is required/);
        expect(() => createDcaPublisher(config({ signingKid: "" }))).toThrow(/signingKid is required/);
        expect(() => createDcaPublisher(undefined as any)).toThrow(/configuration object/);
    });

    it("periodMinutes must divide one UTC day", () => {
        for (const periodMinutes of [0, -60, 7, 90.5, 1441, Number.NaN]) {
            expect(() => createDcaPublisher(config({ periodMinutes })), String(periodMinutes)).toThrow(
                /periodMinutes must be a whole number of minutes that divides 1440/,
            );
        }
        for (const periodMinutes of [5, 15, 30, 60, 120, 1440]) {
            expect(() => createDcaPublisher(config({ periodMinutes }))).not.toThrow();
        }
    });

    it("a period shorter than 5 minutes is refused by the canonical construction (at most 288 per day)", () => {
        expect(() => createDcaPublisher(config({ periodMinutes: 4 }))).toThrow(/288 positions/);
        expect(() => createDcaPublisher(config({ periodMinutes: 4, periodKeySecret: undefined }))).not.toThrow();
    });

    it("periodKeySecret must decode to exactly 32 bytes", () => {
        expect(() => createDcaPublisher(config({ periodKeySecret: toB64u(new Uint8Array(31)) }))).toThrow(
            /exactly 32 bytes, got 31/,
        );
        expect(() => createDcaPublisher(config({ periodKeySecret: toB64u(new Uint8Array(16)) }))).toThrow(
            /exactly 32 bytes, got 16/,
        );
        expect(() => createDcaPublisher(config({ periodKeySecret: toB64u(new Uint8Array(33)) }))).toThrow(
            /exactly 32 bytes, got 33/,
        );
        expect(() => createDcaPublisher(config({ periodKeySecret: "" }))).toThrow(/base64 or base64url/);
        expect(() => createDcaPublisher(config({ periodKeySecret: "not a secret!" }))).toThrow(/base64 or base64url/);
    });

    it("issuers must be listed, each with name, keyId, PEM and a supported algorithm", () => {
        expect(() => createDcaPublisher(config({ issuers: [] }))).toThrow(/at least one issuer/);
        expect(() =>
            createDcaPublisher(config({ issuers: [{ issuerName: "sesamy", keyId: "", publicKeyPem: issuer.publicKeyPem }] })),
        ).toThrow(/issuerName, keyId and publicKeyPem/);
        expect(() =>
            createDcaPublisher(
                config({
                    issuers: [{ issuerName: "sesamy", keyId: "k", publicKeyPem: issuer.publicKeyPem, algorithm: "ed25519" as any }],
                }),
            ),
        ).toThrow(/"ecdh-p256" or "rsa-oaep"/);
    });
});

describe("key material and origin are checked at first use", () => {
    it("a non-https or non-canonical origin refuses (no development profile)", async () => {
        for (const origin of [
            "http://www.acme-news.example",
            "http://localhost:3000",
            "https://www.acme-news.example/",
            "https://www.acme-news.example/articles",
            "www.acme-news.example",
        ]) {
            await expect(render(config({ origin })), origin).rejects.toThrow(/canonical https publisher context origin/);
            await expect(
                createDcaPublisher(config({ origin })).createShareGrant({
                    resourceId: "article-123",
                    contentNames: ["bodytext"],
                    expiresInSeconds: 60,
                }),
            ).rejects.toThrow(/canonical https/);
        }
    });

    it("a signing key that is not an ES256 PKCS8 private key refuses", async () => {
        await expect(render(config({ signingKeyPem: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----" }))).rejects.toThrow(
            /signingKeyPem is not an ES256/,
        );
        await expect(render(config({ signingKeyPem: signer.publicKeyPem }))).rejects.toThrow(/signingKeyPem is not an ES256/);
    });

    it("an issuer key that is not ECDH P-256 or RSA-OAEP 2048+ refuses", async () => {
        const p384 = await ecdhPair("P-384");
        const rsa1024 = await rsaPair(1024);
        const rsa2048 = await rsaPair(2048);
        const withIssuer = (publicKeyPem: string, algorithm?: "ecdh-p256" | "rsa-oaep") =>
            config({ issuers: [{ issuerName: "sesamy", keyId: "k", publicKeyPem, ...(algorithm ? { algorithm } : {}) }] });

        await expect(render(withIssuer("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"))).rejects.toThrow(
            /publicKeyPem is not an ecdh-p256 or rsa-oaep SPKI public key/,
        );
        await expect(render(withIssuer(p384.publicKeyPem))).rejects.toThrow(/publicKeyPem is not an/);
        await expect(render(withIssuer(rsa1024.publicKeyPem))).rejects.toThrow(/2048/);
        await expect(render(withIssuer(rsa2048.publicKeyPem, "ecdh-p256"))).rejects.toThrow(
            /publicKeyPem is not an ecdh-p256 SPKI public key/,
        );
        await expect(render(withIssuer(issuer.publicKeyPem, "rsa-oaep"))).rejects.toThrow(
            /publicKeyPem is not an rsa-oaep SPKI public key/,
        );
        await expect(render(withIssuer(rsa2048.publicKeyPem))).resolves.toBeDefined();
    });
});

describe("render input", () => {
    it("accessGroups without a periodKeySecret refuses", async () => {
        await expect(
            render(config({ periodKeySecret: undefined }), [{ ...ITEM, accessGroups: ["premium"] }]),
        ).rejects.toThrow(/names accessGroups, which needs a periodKeySecret/);
        await expect(render(config({ periodKeySecret: undefined }), [{ ...ITEM, accessGroups: [] }])).resolves.toBeDefined();
    });

    it("data must be a plain JSON object", async () => {
        for (const data of [undefined, null, [], "x", 1, new Date(), new (class Article {})()]) {
            await expect(render(config(), [ITEM], data), String(data)).rejects.toThrow(/data must be a plain JSON object/);
        }
        await expect(render(config(), [ITEM], { bad: () => 1 })).rejects.toThrow();
        await expect(render(config(), [ITEM], { bad: Number.NaN })).rejects.toThrow();
        await expect(render(config(), [ITEM], Object.create(null))).resolves.toBeDefined();
    });

    it("an item member the publisher does not know refuses, so a typo cannot drop a group", async () => {
        await expect(render(config(), [{ ...ITEM, accessGroup: ["premium"] }])).rejects.toThrow(
            /item "bodytext" has no member accessGroup/,
        );
    });

    it("a base64 secret and its base64url spelling derive the same period keys", async () => {
        const bytes = new Uint8Array(32).map((_, index) => 250 - index);
        const base64 = Buffer.from(bytes).toString("base64");
        expect(base64).toMatch(/[+/=]/);
        const keysFor = async (periodKeySecret: string) => {
            const { dcaData } = await render(config({ periodKeySecret }), [{ ...ITEM, accessGroups: ["premium"] }]);
            const result = await unlockWith({
                dcaData,
                issuerName: "sesamy",
                publisherPublicKey: signer.publicKeyPem,
                kid: "sign-1",
                openingKey: { keyId: "enc-1", algorithm: "ecdh-p256", privateKeyPem: issuer.privateKeyPem },
                grant: { accessGroups: ["premium"] },
            });
            return Object.fromEntries(
                Object.entries(issuedKeys(result).periodKeys).map(([coordinate, key]) => [coordinate, toHex(key)]),
            );
        };
        const fromBase64 = await keysFor(base64);
        expect(Object.keys(fromBase64)).toHaveLength(2);
        expect(await keysFor(toB64u(bytes))).toEqual(fromBase64);
    });
});
