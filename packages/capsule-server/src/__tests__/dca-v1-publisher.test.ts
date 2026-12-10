/**
 * createDcaPublisher end to end: render, open through the test-only reference
 * issuer (base, no extensions), then decrypt every item with an independent
 * WebCrypto implementation of the spec (support/dca-v1.ts).
 */

import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createDcaPublisher, type DcaPublisherConfig, type DcaRenderInput } from "../dca-publisher";
import {
    canonicalPeriodKey,
    chainInfo,
    decodeJwt,
    ecdhPair,
    ecdsaPair,
    fromB64u,
    hkdf16,
    issuedKeys,
    openContent,
    rsaPair,
    toB64u,
    toHex,
    unwrapContentKey,
    unlockWith,
    wrapNonce,
    aesGcm,
    type OpeningKey,
    type PemPair,
} from "./support/dca-v1";

const ORIGIN = "https://www.acme-news.example";
const KID = "sign-2026-12";
const NOW = new Date("2025-10-23T14:20:00.000Z");
const clock = { now: () => new Date(NOW.getTime()) };
const SECRET = toB64u(new Uint8Array(32).fill(0x2a));

const DATA = {
    entitlementScopes: ["sid:acme-plus-monthly"],
    paywallUrl: "https://www.acme-news.example/subscribe",
    resourceUrl: "https://www.acme-news.example/articles/article-123",
    section: { name: "politics", tags: ["harbour"], weight: 1.5, live: false, editor: null },
};
const BODY = "<p>The council voted 7-2 to rezone the harbour.</p>";
const SIDEBAR = "<p>The harbour plan goes to a second reading.</p>";

let signer: PemPair;
let ecdhIssuer: PemPair;
let rsaIssuer: PemPair;
let ecdhOpening: OpeningKey;
let rsaOpening: OpeningKey;

beforeAll(async () => {
    [signer, ecdhIssuer, rsaIssuer] = await Promise.all([ecdsaPair(), ecdhPair(), rsaPair()]);
    ecdhOpening = { keyId: "enc-ecdh", algorithm: "ecdh-p256", privateKeyPem: ecdhIssuer.privateKeyPem };
    rsaOpening = { keyId: "enc-rsa", algorithm: "rsa-oaep", privateKeyPem: rsaIssuer.privateKeyPem };
});

function config(overrides: Partial<DcaPublisherConfig> = {}): DcaPublisherConfig {
    return {
        origin: ORIGIN,
        signingKeyPem: signer.privateKeyPem,
        signingKid: KID,
        periodKeySecret: SECRET,
        issuers: [
            { issuerName: "sesamy", keyId: "enc-ecdh", publicKeyPem: ecdhIssuer.publicKeyPem },
            { issuerName: "acme_fallback", keyId: "enc-rsa", publicKeyPem: rsaIssuer.publicKeyPem },
        ],
        clock,
        ...overrides,
    };
}

function input(overrides: Partial<DcaRenderInput> = {}): DcaRenderInput {
    return {
        resourceId: "article-123",
        data: structuredClone(DATA),
        items: [
            { name: "bodytext", value: BODY, accessGroups: ["premium"] },
            { name: "sidebar", value: SIDEBAR },
        ],
        ...overrides,
    };
}

const ISSUERS = [
    { issuerName: "sesamy", algorithm: "ecdh-p256", opening: () => ecdhOpening },
    { issuerName: "acme_fallback", algorithm: "rsa-oaep", opening: () => rsaOpening },
];

function unlock(dcaData: any, issuerName: string, opening: OpeningKey, grant: { contentNames?: string[]; accessGroups?: string[] }) {
    return unlockWith({ dcaData, issuerName, publisherPublicKey: signer.publicKeyPem, kid: KID, openingKey: opening, grant });
}

/** Period keys the issuer hands out for `group`, by label. */
async function periodKeysFrom(dcaData: any, group = "premium", issuer = { issuerName: "sesamy", opening: ecdhOpening }) {
    const result = await unlock(dcaData, issuer.issuerName, issuer.opening, { accessGroups: [group] });
    expect(result.response.status).toBe(200);
    const out: Record<string, string> = {};
    for (const [coordinate, key] of Object.entries(issuedKeys(result).periodKeys)) {
        out[coordinate.split(" ")[1]] = toHex(key);
    }
    return out;
}

describe("independent spec helpers match the upstream worked vectors", () => {
    it("wrap nonce: content-protection 4.1 worked example", async () => {
        const nonce = await wrapNonce("AAECAwQFBgcICQoLDA0ODw", "bodytext", "premium", "251023T1400");
        expect(toHex(nonce)).toBe("5bc590cb902de4d359b2c28b");
    });

    it("period-key wrap: PORTING.md vector (period key 03.., content key 07..)", async () => {
        const nonce = await wrapNonce("AAECAwQFBgcICQoLDA0ODw", "bodytext", "premium", "251023T1400");
        const wrapped = await aesGcm("encrypt", new Uint8Array(16).fill(3), nonce, new Uint8Array(16).fill(7));
        expect(toB64u(wrapped)).toBe("or3lLd47H4ELVxwMVP2fnSsMZlYpaOT2YFd1WXVZfBE");
        const unwrapped = await unwrapContentKey(
            new Uint8Array(16).fill(3),
            "AAECAwQFBgcICQoLDA0ODw",
            "bodytext",
            "premium",
            "251023T1400",
            "or3lLd47H4ELVxwMVP2fnSsMZlYpaOT2YFd1WXVZfBE",
        );
        expect(toHex(unwrapped)).toBe("07".repeat(16));
    });

    it("canonical construction: chain-key primitive vectors, and the one-chain contexts", async () => {
        const path = fileURLToPath(
            new URL(
                "../../test-fixtures/dca-v1/vectors/v1/profiles/dca-profile-chain-keys/chain-key-primitives.json",
                import.meta.url,
            ),
        );
        const vectors = JSON.parse(readFileSync(path, "utf8"));
        const { operations } = vectors.input;
        const { observations } = vectors.expected;
        expect(operations).toHaveLength(11);
        for (const [index, { input: row }] of operations.entries()) {
            const okm = await hkdf16(fromB64u(row.ikmBase64url), fromB64u(row.infoBase64url));
            expect(toB64u(okm)).toBe(observations[index].okmBase64url);
        }
        // Rows 3 and 11 are a Root and a Leaf of the chainsPerDay=1, periodMinutes=5 geometry.
        expect(toB64u(chainInfo(1, "premium", 1, 5, 0x01bfe400, 287))).toBe(operations[2].input.infoBase64url);
        expect(toB64u(chainInfo(3, "premium", 1, 5, 0x01bfe400, 287))).toBe(operations[10].input.infoBase64url);
    });
});

describe("round trip through a base issuer", () => {
    for (const { issuerName, algorithm, opening } of ISSUERS) {
        it(`${issuerName} (${algorithm}): content key and period key routes decrypt independently`, async () => {
            const { dcaData, sealedContent } = await createDcaPublisher(config()).render(input());
            const renderId = dcaData.resource.renderId;

            const result = await unlock(dcaData, issuerName, opening(), {
                contentNames: ["sidebar"],
                accessGroups: ["premium"],
            });
            expect(result.response.status).toBe(200);
            const { contentKeys, periodKeys } = issuedKeys(result);
            expect(Object.keys(contentKeys)).toEqual(["sidebar"]);
            expect(Object.keys(periodKeys)).toEqual(["premium 251023T1400", "premium 251023T1500"]);

            // The ungrouped item opens under its content key.
            expect(await openContent(contentKeys.sidebar, renderId, "sidebar", sealedContent.sidebar)).toBe(SIDEBAR);

            // The grouped item opens from either period key through its wrap.
            const record = dcaData.contentData.find((item) => item.contentName === "bodytext")!;
            expect(record.keys!.map((entry) => `${entry.accessGroup} ${entry.period}`)).toEqual(Object.keys(periodKeys));
            for (const entry of record.keys!) {
                const contentKey = await unwrapContentKey(
                    periodKeys[`${entry.accessGroup} ${entry.period}`],
                    renderId,
                    "bodytext",
                    entry.accessGroup,
                    entry.period,
                    entry.key,
                );
                expect(await openContent(contentKey, renderId, "bodytext", sealedContent.bodytext)).toBe(BODY);
            }
            expect(dcaData.contentData.find((item) => item.contentName === "sidebar")!.keys).toBeUndefined();
        });

        it(`${issuerName}: every item's content key is sealed to it, grouped items included`, async () => {
            const { dcaData, sealedContent } = await createDcaPublisher(config()).render(input());
            const result = await unlock(dcaData, issuerName, opening(), {
                contentNames: ["bodytext", "sidebar"],
            });
            expect(result.response.status).toBe(200);
            const { contentKeys, periodKeys } = issuedKeys(result);
            expect(Object.keys(periodKeys)).toEqual([]);
            const renderId = dcaData.resource.renderId;
            expect(await openContent(contentKeys.bodytext, renderId, "bodytext", sealedContent.bodytext)).toBe(BODY);
            expect(await openContent(contentKeys.sidebar, renderId, "sidebar", sealedContent.sidebar)).toBe(SIDEBAR);
        });
    }

    it("the issuer's policy sees the signed data exactly as given", async () => {
        const { dcaData } = await createDcaPublisher(config()).render(input());
        const result = await unlock(dcaData, "sesamy", ecdhOpening, { contentNames: ["sidebar"] });
        const asked = result.asked[0] as any;
        expect(asked.resource.data).toEqual(DATA);
        expect(asked.resource.origin).toBe(ORIGIN);
        expect(asked.resource.resourceId).toBe("article-123");
        expect(asked.requested.contentNames).toEqual(["bodytext", "sidebar"]);
        expect(asked.requested.accessGroups).toEqual(["premium"]);
    });

    it("byte values and explicit content types pass through; text defaults to text/html", async () => {
        const bytes = new TextEncoder().encode('{"score":"7-2"}');
        const { dcaData, sealedContent } = await createDcaPublisher(config()).render(
            input({
                items: [
                    { name: "bodytext", value: BODY },
                    { name: "scores", value: bytes, contentType: "application/json" },
                ],
            }),
        );
        expect(dcaData.contentData.map((item) => [item.contentName, item.contentType])).toEqual([
            ["bodytext", "text/html"],
            ["scores", "application/json"],
        ]);
        const result = await unlock(dcaData, "sesamy", ecdhOpening, { contentNames: ["scores"] });
        const { contentKeys } = issuedKeys(result);
        expect(
            await openContent(contentKeys.scores, dcaData.resource.renderId, "scores", sealedContent.scores),
        ).toBe('{"score":"7-2"}');
    });
});

describe("output carries base members only", () => {
    it("no chain keys, geometry, unlockUrl or item aad/nonce; the resourceJWT is the base form", async () => {
        const { dcaData, markup, sealedContent } = await createDcaPublisher(config()).render(input());
        expect(dcaData.version).toBe("1");
        expect(Object.keys(dcaData).sort()).toEqual(["contentData", "issuerData", "resource", "resourceJWT", "version"]);
        expect("periodGeometry" in dcaData).toBe(false);
        for (const block of dcaData.issuerData) {
            expect(Object.keys(block).sort()).toEqual(["issuerName", "keyId", "sealed"]);
            expect(Object.keys(block.sealed).sort()).toEqual(["contentKeys", "periodKeys"]);
        }
        for (const item of dcaData.contentData) {
            expect("aad" in item).toBe(false);
            expect("nonce" in item).toBe(false);
        }
        expect(JSON.stringify(dcaData)).not.toMatch(/chainKeys|periodGeometry|unlockUrl|cutoff/);

        const { header, payload } = decodeJwt(dcaData.resourceJWT);
        expect(header).toEqual({ alg: "ES256", typ: "JWT", kid: KID });
        expect(Object.keys(payload)).toEqual(["renderId", "origin", "issuedAt", "resourceId", "data"]);
        expect(payload.renderId).toMatch(/^[A-Za-z0-9_-]{22}$/);
        expect(payload.origin).toBe(ORIGIN);
        expect(payload.issuedAt).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/);
        expect(payload.issuedAt).toBe(NOW.toISOString());
        expect(payload.resourceId).toBe("article-123");
        expect(payload.data).toEqual(DATA);
        expect(dcaData.resource).toEqual(payload);

        // The markup is the two inert JSON carriers, holding exactly the render.
        const scripts = [...markup.matchAll(/<script type="application\/json" class="([^"]+)">(.*?)<\/script>/gs)];
        expect(scripts.map(([, className]) => className)).toEqual(["dca-data", "dca-sealed-content"]);
        expect(JSON.parse(scripts[0][2])).toEqual(dcaData);
        expect(JSON.parse(scripts[1][2])).toEqual(
            Object.entries(sealedContent).map(([contentName, content]) => ({ contentName, content })),
        );
    });

    it("an issuer with nothing on the page still gets a block per configured issuer", async () => {
        const { dcaData } = await createDcaPublisher(config({ periodKeySecret: undefined })).render(
            input({ items: [{ name: "sidebar", value: SIDEBAR }] }),
        );
        expect(dcaData.issuerData.map((block) => block.issuerName)).toEqual(["sesamy", "acme_fallback"]);
        for (const block of dcaData.issuerData) {
            expect(block.sealed.contentKeys!.map((entry) => entry.contentName)).toEqual(["sidebar"]);
            expect(block.sealed.periodKeys ?? []).toEqual([]);
        }
    });
});

describe("period keys are the canonical construction over periodKeySecret", () => {
    it("hourly: the issued period keys equal canonical periodKey[t] (chainsPerDay 1, periodMinutes 60)", async () => {
        const { dcaData } = await createDcaPublisher(config()).render(input());
        const secret = fromB64u(SECRET);
        expect(await periodKeysFrom(dcaData)).toEqual({
            "251023T1400": toHex(await canonicalPeriodKey(secret, "premium", { chainsPerDay: 1, periodMinutes: 60 }, "251023T1400")),
            "251023T1500": toHex(await canonicalPeriodKey(secret, "premium", { chainsPerDay: 1, periodMinutes: 60 }, "251023T1500")),
        });
    });

    it("periodMinutes 15: labels and keys follow the configured period", async () => {
        const { dcaData } = await createDcaPublisher(config({ periodMinutes: 15 })).render(input());
        const secret = fromB64u(SECRET);
        expect(await periodKeysFrom(dcaData)).toEqual({
            "251023T1415": toHex(await canonicalPeriodKey(secret, "premium", { chainsPerDay: 1, periodMinutes: 15 }, "251023T1415")),
            "251023T1430": toHex(await canonicalPeriodKey(secret, "premium", { chainsPerDay: 1, periodMinutes: 15 }, "251023T1430")),
        });
    });

    it("the RSA issuer gets the same period keys as the ECDH issuer", async () => {
        const { dcaData } = await createDcaPublisher(config()).render(input());
        expect(await periodKeysFrom(dcaData, "premium", { issuerName: "acme_fallback", opening: rsaOpening })).toEqual(
            await periodKeysFrom(dcaData),
        );
    });
});

describe("multi-node determinism", () => {
    it("two publishers with the same secret derive identical period keys", async () => {
        const nodeA = await createDcaPublisher(config()).render(input());
        const nodeB = await createDcaPublisher(config()).render(input());
        expect(nodeA.dcaData.resource.renderId).not.toBe(nodeB.dcaData.resource.renderId);
        expect(await periodKeysFrom(nodeB.dcaData)).toEqual(await periodKeysFrom(nodeA.dcaData));
    });

    it("a different secret, group or period gives different period keys", async () => {
        const base = await periodKeysFrom((await createDcaPublisher(config()).render(input())).dcaData);

        const otherSecret = toB64u(new Uint8Array(32).fill(0x2b));
        const rotated = await periodKeysFrom(
            (await createDcaPublisher(config({ periodKeySecret: otherSecret })).render(input())).dcaData,
        );
        expect(Object.keys(rotated)).toEqual(Object.keys(base));
        for (const t of Object.keys(base)) expect(rotated[t]).not.toBe(base[t]);

        const basic = await periodKeysFrom(
            (
                await createDcaPublisher(config()).render(
                    input({ items: [{ name: "bodytext", value: BODY, accessGroups: ["basic"] }] }),
                )
            ).dcaData,
            "basic",
        );
        expect(Object.keys(basic)).toEqual(Object.keys(base));
        for (const t of Object.keys(base)) expect(basic[t]).not.toBe(base[t]);

        const later = new Date(NOW.getTime() + 60 * 60 * 1000);
        const nextHour = await periodKeysFrom(
            (await createDcaPublisher(config({ clock: { now: () => later } })).render(input())).dcaData,
        );
        expect(Object.keys(nextHour)).toEqual(["251023T1500", "251023T1600"]);
        expect(nextHour["251023T1500"]).toBe(base["251023T1500"]);
        expect(nextHour["251023T1600"]).not.toBe(base["251023T1400"]);
        expect(nextHour["251023T1600"]).not.toBe(base["251023T1500"]);
    });

    it("every render draws a fresh renderId and fresh content keys", async () => {
        const publisher = createDcaPublisher(config());
        const contentKeysOf = async () => {
            const { dcaData } = await publisher.render(input());
            const result = await unlock(dcaData, "sesamy", ecdhOpening, { contentNames: ["bodytext", "sidebar"] });
            const { contentKeys } = issuedKeys(result);
            return { renderId: dcaData.resource.renderId, bodytext: toHex(contentKeys.bodytext), sidebar: toHex(contentKeys.sidebar) };
        };
        const first = await contentKeysOf();
        const second = await contentKeysOf();
        expect(second.renderId).not.toBe(first.renderId);
        expect(second.bodytext).not.toBe(first.bodytext);
        expect(second.sidebar).not.toBe(first.sidebar);
        expect(first.bodytext).not.toBe(first.sidebar);
    });
});

describe("isolation between issuers", () => {
    it("a page sealed for issuer A's key does not open with issuer B's private key", async () => {
        const other = await ecdhPair();
        const { dcaData } = await createDcaPublisher(config()).render(input());

        // B's private key presented under A's name and keyId: the envelopes fail to open.
        const wrongKey = await unlock(dcaData, "sesamy", { ...ecdhOpening, privateKeyPem: other.privateKeyPem }, {
            contentNames: ["bodytext", "sidebar"],
            accessGroups: ["premium"],
        });
        expect(issuedKeys(wrongKey)).toEqual({ contentKeys: {}, periodKeys: {} });
        const errors = (wrongKey.response.body as any).errors.map((e: any) => [e.coordinate, e.error]);
        expect(errors).toEqual(
            expect.arrayContaining([
                ["bodytext", "unseal_failed"],
                ["sidebar", "unseal_failed"],
            ]),
        );

        // B's own keyId is not on the page: the issuer has no key to open with.
        const unknownKey = await unlock(dcaData, "sesamy", { keyId: "enc-other", algorithm: "ecdh-p256", privateKeyPem: other.privateKeyPem }, {
            contentNames: ["bodytext", "sidebar"],
        });
        expect(issuedKeys(unknownKey)).toEqual({ contentKeys: {}, periodKeys: {} });
        expect(unknownKey.response.status).not.toBe(200);
        expect(unknownKey.code).toBeDefined();
    });

    it("a page for issuer A carries no block for an issuer it was not configured with", async () => {
        const { dcaData } = await createDcaPublisher(
            config({ issuers: [{ issuerName: "sesamy", keyId: "enc-ecdh", publicKeyPem: ecdhIssuer.publicKeyPem }] }),
        ).render(input());
        expect(dcaData.issuerData.map((block) => block.issuerName)).toEqual(["sesamy"]);
        await expect(
            unlock(dcaData, "acme_fallback", rsaOpening, { contentNames: ["sidebar"] }),
        ).rejects.toThrow(/no issuer block/);
    });
});
