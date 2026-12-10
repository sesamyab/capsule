/**
 * createDcaPublisher configuration and render input validation. Every
 * configuration and key error rejects createDcaPublisher; render input errors
 * reject render. Most refusals are the reference publisher's own.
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

async function render(cfg: DcaPublisherConfig, items: any[] = [ITEM], ...data: any[]) {
    return (await createDcaPublisher(cfg)).render({ resourceId: "article-123", data: data.length ? data[0] : {}, items });
}

describe("createDcaPublisher refuses a bad configuration", () => {
    it("the origin must be the canonical https origin (no development profile)", async () => {
        for (const origin of [
            undefined,
            "",
            "http://www.acme-news.example",
            "http://localhost:3000",
            "https://www.acme-news.example/",
            "https://www.acme-news.example/articles",
            "www.acme-news.example",
        ]) {
            await expect(createDcaPublisher(config({ origin: origin as any })), String(origin)).rejects.toThrow(
                /canonical https publisher context origin/,
            );
        }
    });

    it("the signing key must be an ES256 PKCS8 private key, and the kid is required", async () => {
        for (const signingKeyPem of [
            undefined,
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "not a pem",
        ]) {
            await expect(createDcaPublisher(config({ signingKeyPem: signingKeyPem as any }))).rejects.toThrow(
                /signingKeyPem is not an ES256/,
            );
        }
        await expect(createDcaPublisher(config({ signingKeyPem: signer.publicKeyPem }))).rejects.toThrow(
            /signingKeyPem is not an ES256/,
        );
        await expect(createDcaPublisher(config({ signingKid: "" }))).rejects.toThrow(/signingKid is required/);
        await expect(createDcaPublisher(config({ signingKid: undefined as any }))).rejects.toThrow(
            /signingKid is required/,
        );
        await expect(createDcaPublisher(undefined as any)).rejects.toThrow(/configuration object/);
    });

    it("periodMinutes must divide one UTC day", async () => {
        for (const periodMinutes of [0, -60, 7, 90.5, 1441, Number.NaN]) {
            await expect(createDcaPublisher(config({ periodMinutes })), String(periodMinutes)).rejects.toThrow(
                /periodMinutes is a positive divisor of 1440/,
            );
            await expect(
                createDcaPublisher(config({ periodMinutes, periodKeySecret: undefined })),
                String(periodMinutes),
            ).rejects.toThrow(/period length must/);
        }
        for (const periodMinutes of [5, 15, 30, 60, 120, 1440]) {
            await expect(createDcaPublisher(config({ periodMinutes }))).resolves.toBeDefined();
        }
    });

    it("a period shorter than 5 minutes is refused by the canonical construction (at most 288 per day)", async () => {
        await expect(createDcaPublisher(config({ periodMinutes: 4 }))).rejects.toThrow(/288 positions/);
        await expect(createDcaPublisher(config({ periodMinutes: 4, periodKeySecret: undefined }))).resolves.toBeDefined();
    });

    it("periodKeySecret must decode to exactly 32 bytes", async () => {
        for (const length of [16, 31, 33]) {
            await expect(
                createDcaPublisher(config({ periodKeySecret: toB64u(new Uint8Array(length)) })),
            ).rejects.toThrow(new RegExp(`periodKeySecret must decode to exactly 32 bytes, got ${length}`));
        }
        await expect(createDcaPublisher(config({ periodKeySecret: "" }))).rejects.toThrow(/base64 or base64url/);
        await expect(createDcaPublisher(config({ periodKeySecret: "not a secret!" }))).rejects.toThrow(
            /base64 or base64url/,
        );
    });

    it("issuers must be listed, each with a name, a keyId and a supported public key", async () => {
        const p384 = await ecdhPair("P-384");
        const rsa1024 = await rsaPair(1024);
        const rsa2048 = await rsaPair(2048);
        const withIssuer = (fields: Record<string, unknown>) =>
            config({ issuers: [{ issuerName: "sesamy", keyId: "k", publicKeyPem: issuer.publicKeyPem, ...fields }] });

        await expect(createDcaPublisher(config({ issuers: [] }))).rejects.toThrow(/at least one issuer/);
        await expect(createDcaPublisher(withIssuer({ keyId: "" }))).rejects.toThrow(/keyId/);
        await expect(createDcaPublisher(withIssuer({ issuerName: "Not A Name" }))).rejects.toThrow();
        for (const publicKeyPem of [
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            p384.publicKeyPem,
            signer.privateKeyPem,
        ]) {
            await expect(createDcaPublisher(withIssuer({ publicKeyPem }))).rejects.toThrow(
                /publicKeyPem is not an ECDH P-256 or RSA SPKI public key/,
            );
        }
        await expect(createDcaPublisher(withIssuer({ publicKeyPem: undefined }))).rejects.toThrow(/publicKeyPem/);
        await expect(createDcaPublisher(withIssuer({ limits: { maxEntries: 0 } }))).rejects.toThrow(
            /invalid issuer request limit maxEntries/,
        );
        await expect(createDcaPublisher(withIssuer({ limits: { maxItems: 20 } }))).rejects.toThrow(
            /invalid issuer request limit maxItems/,
        );
        // RSA below 2048 bits is refused up front, not on the first render.
        await expect(createDcaPublisher(withIssuer({ publicKeyPem: rsa1024.publicKeyPem }))).rejects.toThrow(
            /RSA key of 1024 bits; at least 2048 are required/,
        );
        await expect(render(withIssuer({ publicKeyPem: rsa2048.publicKeyPem }))).resolves.toBeDefined();
    });
});

describe("render input", () => {
    it("accessGroups without a periodKeySecret are refused by the reference", async () => {
        await expect(
            render(config({ periodKeySecret: undefined }), [{ ...ITEM, accessGroups: ["premium"] }]),
        ).rejects.toThrow(/names accessGroups, and this publisher holds no periodKeySupply/);
        await expect(render(config({ periodKeySecret: undefined }), [{ ...ITEM, accessGroups: [] }])).resolves.toBeDefined();
    });

    it("data must be a plain JSON object", async () => {
        for (const data of [undefined, null, [], "x", 1, new Date(), new (class Article {})(), { bad: () => 1 }, { bad: Number.NaN }]) {
            await expect(render(config(), [ITEM], data), String(data)).rejects.toThrow(
                /resource data is a non-array plain JSON object/,
            );
        }
        await expect(render(config(), [ITEM], Object.create(null))).resolves.toBeDefined();
    });

    it("the Sesamy data members are checked when present; other members pass through", async () => {
        for (const entitlementScopes of ["sid:acme-plus-monthly", [""], [1], [null], {}]) {
            await expect(render(config(), [ITEM], { entitlementScopes })).rejects.toThrow(
                /data.entitlementScopes must be a list of non-empty strings/,
            );
        }
        for (const member of ["paywallUrl", "resourceUrl"]) {
            for (const value of ["/subscribe", "http://www.acme-news.example/subscribe", "acme", 1, ["https://x.example"]]) {
                await expect(render(config(), [ITEM], { [member]: value }), `${member}=${value}`).rejects.toThrow(
                    new RegExp(`data.${member} must be an absolute https URL`),
                );
            }
        }
        const data = {
            entitlementScopes: [],
            paywallUrl: "https://www.acme-news.example/subscribe",
            resourceUrl: "https://www.acme-news.example/articles/article-123",
            section: "/politics",
        };
        const { dcaData } = await render(config(), [ITEM], data);
        expect(dcaData.resource.data).toEqual(data);
    });

    it("an item member the reference does not know refuses, so a typo cannot drop a group", async () => {
        await expect(render(config(), [{ ...ITEM, accessGroup: ["premium"] }])).rejects.toThrow(
            /a render item has no accessGroup/,
        );
    });

    it("byte values need a contentType; text defaults to text/html", async () => {
        const bytes = new TextEncoder().encode("{}");
        await expect(render(config(), [{ name: "scores", value: bytes }])).rejects.toThrow(/contentType/);
        const { dcaData } = await render(config(), [
            { name: "scores", value: bytes, contentType: "application/json" },
            ITEM,
        ]);
        expect(dcaData.contentData.map((item) => item.contentType)).toEqual(["application/json", "text/html"]);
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
