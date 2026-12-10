/**
 * @vitest-environment-options {"url": "https://www.acme-news.example/articles/article-1"}
 */
/**
 * DcaClient on DCA v1 pages: real createDcaPublisher output (capsule-server),
 * answered by the test-only reference issuer (capsule-server/test-vendor), read
 * by DcaClient.processPage / renderToPage.
 */

import { describe, it, expect, vi, beforeAll, afterEach } from "vitest";
import { DcaClient } from "../dca-client";
import {
    createDcaPublisher,
    type DcaRenderItem,
} from "../../../capsule-server/src/dca-publisher";
import {
    ecdhPair,
    ecdsaPair,
    ecdsaPublicKey,
    openingPrivateKey,
    type PemPair,
} from "../../../capsule-server/src/__tests__/support/dca-v1";
import { createIssuerCore } from "../../../capsule-server/test-vendor/dca-issuer/integration-issuer/createIssuerCore.js";
import { KeyDelivery } from "../../../capsule-server/test-vendor/dca-issuer/adapter-issuer/KeyDelivery.js";
import * as ecdhIssuerProfile from "../../../capsule-server/test-vendor/dca-issuer/extensions/client-bound-transport/core-issuer/ecdhP256.js";

const ORIGIN = "https://www.acme-news.example";
const KID = "sign-2026-12";
const ISSUER = "sesamy";
const KEY_ID = "enc-ecdh";
const UNLOCK_URL = "https://api.acme-issuer.example/unlock";

const BODY = "<p>The council voted 7-2 to rezone the harbour.</p>";
const SIDEBAR = "<p>The harbour plan goes to a second reading.</p>";
const FACTBOX = "<p>Votes: 7 for, 2 against.</p>";

let signer: PemPair;
let opening: PemPair;
let publisher: Awaited<ReturnType<typeof createDcaPublisher>>;

beforeAll(async () => {
    // jsdom replaces the global DOMException, but Node's WebCrypto throws its
    // own, so the reference's `instanceof DOMException` miss check (a wrong
    // trial key) would fail here though not in a browser. Restore Node's.
    const nodeDomException = await crypto.subtle
        .decrypt(
            { name: "AES-GCM", iv: new Uint8Array(12) },
            await crypto.subtle.importKey("raw", new Uint8Array(16), "AES-GCM", false, ["decrypt"]),
            new Uint8Array(16),
        )
        .then(() => DOMException, (err: Error) => err.constructor);
    vi.stubGlobal("DOMException", nodeDomException);

    [signer, opening] = await Promise.all([ecdsaPair(), ecdhPair()]);
    publisher = await createDcaPublisher({
        origin: ORIGIN,
        signingKeyPem: signer.privateKeyPem,
        signingKid: KID,
        periodKeySecret: btoa(String.fromCharCode(...new Uint8Array(32).fill(0x2a))),
        issuers: [{ issuerName: ISSUER, keyId: KEY_ID, publicKeyPem: opening.publicKeyPem }],
    });
});

afterEach(() => {
    document.body.innerHTML = "";
    localStorage.clear();
});

interface Grant {
    contentNames?: string[];
    accessGroups?: string[];
    /** An issuer without client-bound delivery: it answers directly even to a client-bound offer. */
    directOnly?: boolean;
}

/**
 * The reference issuer's answer to one unlock request document. A request
 * offering a client key is answered client-bound (ECDH-P256 via KeyDelivery),
 * unless the issuer is `directOnly`.
 */
async function issuerAnswer(request: unknown, grant: Grant): Promise<{ status: number; body: any }> {
    const { processor, endpoint } = createIssuerCore({
        operatingIssuerNames: [ISSUER],
        periodKeyInput: true,
        notDeliveredReport: "complete",
        accessPolicy: {
            decide(_claims, requested) {
                return {
                    contentNames: requested.contentNames.filter((name) =>
                        (grant.contentNames ?? []).includes(name),
                    ),
                    periodGrants: (grant.accessGroups ?? []).map((accessGroup) => ({
                        accessGroup,
                        periods: requested.periodCoordinates[accessGroup] ?? [],
                    })),
                };
            },
        },
    });
    const privateKey = await openingPrivateKey("ecdh-p256", opening.privateKeyPem);
    const registration = {
        kid: KID,
        publicKey: await ecdsaPublicKey(signer.publicKeyPem),
        openingKeys: {
            get: (issuerName: string, keyId: string) =>
                issuerName === ISSUER && keyId === KEY_ID
                    ? { algorithm: "ecdh-p256", privateKey }
                    : undefined,
        },
    };
    const admission = (processor as any).admit(JSON.stringify(request));
    if (admission.kind !== "admitted") return (endpoint as any).refusal(admission).response;
    const delivery = new KeyDelivery({
        profile: ecdhIssuerProfile,
        random: { bytes: (n: number) => crypto.getRandomValues(new Uint8Array(n)) },
    });
    const clientBound = !grant.directOnly && admission.request.clientPublicKey !== undefined;
    const view = await delivery.preflight(clientBound ? "client-bound" : "direct", admission.request);
    const result = await (endpoint as any).handleRequest({ request: admission.request, registration });
    if (result.response.status !== 200) return result.response;
    return { status: 200, body: await delivery.prepare(result.response.body, view) };
}

/** An unlockFn like sesamy-js's: the issuer's JSON on 200, else an Error carrying the status. */
function issuerUnlockFn(grant: Grant) {
    return vi.fn(async (_url: string, body: unknown) => {
        const response = await issuerAnswer(body, grant);
        if (response.status !== 200) {
            throw Object.assign(new Error(`DCA unlock failed: ${response.status}`), {
                status: response.status,
            });
        }
        return response.body;
    });
}

async function articleMarkup(resourceId: string, items: DcaRenderItem[], placeholders = items.map((i) => i.name)) {
    const { markup } = await publisher.render({
        resourceId,
        data: { entitlementScopes: ["sid:acme-plus-monthly"] },
        items,
    });
    return `<article publisher-content-id="${resourceId}">${markup}${placeholders
        .map((name) => `<div data-dca-content-name="${name}">teaser</div>`)
        .join("")}</article>`;
}

async function setupArticle(resourceId: string, items: DcaRenderItem[]): Promise<HTMLElement> {
    document.body.innerHTML = await articleMarkup(resourceId, items);
    return document.querySelector(`article[publisher-content-id="${resourceId}"]`)!;
}

const premiumBody: DcaRenderItem = { name: "bodytext", value: BODY, accessGroups: ["premium"] };
const premiumSidebar: DcaRenderItem = { name: "sidebar", value: SIDEBAR, accessGroups: ["premium"] };
const plusFactbox: DcaRenderItem = { name: "factbox", value: FACTBOX, accessGroups: ["plus"] };

function client(options: ConstructorParameters<typeof DcaClient>[0] = {}) {
    return new DcaClient({ unlockUrls: { [ISSUER]: UNLOCK_URL }, ...options });
}

describe("v1 round trip", () => {
    it("opens a single item through the configured unlock URL", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        const content = await client({ unlockFn, wrapKeyCache: false }).processPage({ root, shareToken: null });

        expect(content).toEqual({ bodytext: BODY });
        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(unlockFn.mock.calls[0]![0]).toBe(UNLOCK_URL);
    });

    it("opens several items across two access groups in one request", async () => {
        const root = await setupArticle("article-1", [premiumBody, premiumSidebar, plusFactbox]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium", "plus"] });

        const content = await client({ unlockFn, wrapKeyCache: false }).processPage({ root, shareToken: null });

        expect(content).toEqual({ bodytext: BODY, sidebar: SIDEBAR, factbox: FACTBOX });
        expect(unlockFn).toHaveBeenCalledTimes(1);
    });

    it("opens items granted by content name alone", async () => {
        const root = await setupArticle("article-1", [premiumBody, plusFactbox]);
        const unlockFn = issuerUnlockFn({ contentNames: ["bodytext", "factbox"] });

        const content = await client({ unlockFn, wrapKeyCache: false }).processPage({ root, shareToken: null });

        expect(content).toEqual({ bodytext: BODY, factbox: FACTBOX });
    });

    it("rejects with dca_not_delivered and the issuer's report when one group is denied", async () => {
        const root = await setupArticle("article-1", [premiumBody, plusFactbox]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        const err: any = await client({ unlockFn, wrapKeyCache: false })
            .processPage({ root, shareToken: null })
            .then(() => null, (e: unknown) => e);

        expect(err).toBeInstanceOf(Error);
        expect(err.message).toBe('DCA: no key provided for "factbox"');
        expect(err.code).toBe("dca_not_delivered");
        expect(err.details.missing).toEqual(["factbox"]);
        expect(err.details.unlock.status).toBe(200);
        expect(err.details.unlock.notDelivered).toEqual([{ accessGroup: "plus", reason: "denied" }]);
        expect(err.details.grant).toBeUndefined();
    });

    it("POSTs with the default fetch when no unlockFn is given", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const fetch = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
            const answer = await issuerAnswer(JSON.parse(String(init!.body)), { accessGroups: ["premium"] });
            return new Response(JSON.stringify(answer.body), {
                status: answer.status,
                headers: { "content-type": "application/json" },
            });
        });

        const content = await client({ fetch, wrapKeyCache: false }).processPage({ root, shareToken: null });

        expect(content).toEqual({ bodytext: BODY });
        expect(fetch.mock.calls[0]![0]).toBe(UNLOCK_URL);
        expect(fetch.mock.calls[0]![1]!.method).toBe("POST");
    });
});

describe("v1 unlock errors reach the caller", () => {
    it("rejects with the same error object unlockFn threw", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const refusal = Object.assign(new Error("DCA unlock failed: 402 Payment Required"), {
            status: 402,
            paywallId: "pw-1",
            paywall: { id: "pw-1" },
            decisionId: "dec-1",
            strategyId: "str-1",
        });
        const unlockFn = vi.fn().mockRejectedValue(refusal);

        const outcome = await client({ unlockFn, wrapKeyCache: false })
            .processPage({ root, shareToken: null })
            .then(() => null, (err: unknown) => err);

        expect(outcome).toBe(refusal);
    });

    it("rejects with the same error when a share grant also opens nothing", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const refusal = Object.assign(new Error("DCA unlock failed: 401"), { status: 401 });
        const unlockFn = vi.fn().mockRejectedValue(refusal);
        const shareFetch = vi.fn(async () => new Response(null, { status: 403 }));

        const outcome = await client({ unlockFn, shareFetch, wrapKeyCache: false })
            .processPage({ root, shareToken: "a.b.c" })
            .then(() => null, (err: unknown) => err);

        expect(shareFetch).toHaveBeenCalledTimes(1);
        expect(outcome).toBe(refusal);
    });

    it("rejects with the unlockFn error, not the grant's, when the grant request fails too", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const refusal = Object.assign(new Error("DCA unlock failed: 401"), { status: 401 });
        const unlockFn = vi.fn().mockRejectedValue(refusal);
        const shareFetch = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));

        const outcome = await client({ unlockFn, shareFetch, wrapKeyCache: false })
            .processPage({ root, shareToken: "a.b.c" })
            .then(() => null, (err: unknown) => err);

        expect(shareFetch).toHaveBeenCalledTimes(1);
        expect(outcome).toBe(refusal);
    });

    it("rejects with an HTTP error from the default fetch", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const fetch = vi.fn(async () => new Response("{}", { status: 403, statusText: "Forbidden" }));

        await expect(
            client({ fetch, wrapKeyCache: false }).processPage({ root, shareToken: null }),
        ).rejects.toThrow("DCA unlock failed: 403 Forbidden");
    });

    it("rejects when no unlock URL is configured for the issuer", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = vi.fn();

        await expect(
            new DcaClient({ unlockFn, wrapKeyCache: false }).processPage({ root, shareToken: null }),
        ).rejects.toThrow(/unlock endpoint/);
        expect(unlockFn).not.toHaveBeenCalled();
    });
});

describe("v1 issuer choice", () => {
    const FALLBACK = "acme_fallback";
    const FALLBACK_URL = "https://fallback.acme-issuer.example/unlock";

    async function twoIssuerArticle(): Promise<HTMLElement> {
        const twoIssuers = await createDcaPublisher({
            origin: ORIGIN,
            signingKeyPem: signer.privateKeyPem,
            signingKid: KID,
            periodKeySecret: btoa(String.fromCharCode(...new Uint8Array(32).fill(0x2a))),
            issuers: [
                { issuerName: ISSUER, keyId: KEY_ID, publicKeyPem: opening.publicKeyPem },
                { issuerName: FALLBACK, keyId: "enc-fallback", publicKeyPem: opening.publicKeyPem },
            ],
        });
        const { markup } = await twoIssuers.render({ resourceId: "article-1", data: {}, items: [premiumBody] });
        document.body.innerHTML = `<article publisher-content-id="article-1">${markup}</article>`;
        return document.querySelector("article")!;
    }

    async function askedIssuer(options: ConstructorParameters<typeof DcaClient>[0], issuerName?: string) {
        const root = await twoIssuerArticle();
        const unlockFn = vi.fn().mockRejectedValue(new Error("stop"));
        await expect(
            new DcaClient({ unlockFn, wrapKeyCache: false, ...options }).processPage({ root, shareToken: null, issuerName }),
        ).rejects.toThrow("stop");
        return [unlockFn.mock.calls[0]![0], (unlockFn.mock.calls[0]![1] as Record<string, unknown>).issuerName];
    }

    it("asks the first issuer in issuerData when both have an unlock URL", async () => {
        expect(await askedIssuer({ unlockUrls: { [ISSUER]: UNLOCK_URL, [FALLBACK]: FALLBACK_URL } })).toEqual([
            UNLOCK_URL,
            ISSUER,
        ]);
    });

    it("skips a listed issuer that has no unlock URL", async () => {
        expect(await askedIssuer({ unlockUrls: { [FALLBACK]: FALLBACK_URL } })).toEqual([FALLBACK_URL, FALLBACK]);
    });

    it("asks the issuer named by the issuerName option", async () => {
        expect(
            await askedIssuer({ unlockUrls: { [ISSUER]: UNLOCK_URL, [FALLBACK]: FALLBACK_URL } }, FALLBACK),
        ).toEqual([FALLBACK_URL, FALLBACK]);
    });
});

describe("v1 key retention", () => {
    it("wrapKeyCache: false asks the issuer on every call, same page or another", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const reader = client({ unlockFn, wrapKeyCache: false });

        let root = await setupArticle("article-1", [premiumBody]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        root = await setupArticle("article-2", [premiumSidebar]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(3);
        expect(Object.keys(localStorage)).toEqual([]);
    });

    it("by default reuses period keys for another article in the same group", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        let root = await setupArticle("article-1", [premiumBody]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        // A new client, as after a page navigation.
        root = await setupArticle("article-2", [premiumSidebar]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(Object.keys(localStorage).length).toBeGreaterThan(0);
    });

    it("keeps period keys in memory, not localStorage, with a custom wrapKeyCache", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const wrapKeyCache = { get: vi.fn(async () => null), set: vi.fn(async () => undefined) };
        const reader = client({ unlockFn, wrapKeyCache });

        let root = await setupArticle("article-1", [premiumBody]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        root = await setupArticle("article-2", [premiumSidebar]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(Object.keys(localStorage)).toEqual([]);
        expect(wrapKeyCache.set).not.toHaveBeenCalled();
    });

    it("asks the issuer again when a held period key no longer opens the page", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        let root = await setupArticle("article-1", [premiumBody]);
        await client({ unlockFn }).processPage({ root, shareToken: null });

        // Same site, same group and period, rotated periodKeySecret: the held key is stale.
        const rotated = await createDcaPublisher({
            origin: ORIGIN,
            signingKeyPem: signer.privateKeyPem,
            signingKid: KID,
            periodKeySecret: btoa(String.fromCharCode(...new Uint8Array(32).fill(0x07))),
            issuers: [{ issuerName: ISSUER, keyId: KEY_ID, publicKeyPem: opening.publicKeyPem }],
        });
        const { markup } = await rotated.render({ resourceId: "article-2", data: {}, items: [premiumSidebar] });
        document.body.innerHTML = `<article publisher-content-id="article-2">${markup}</article>`;
        root = document.querySelector("article")!;

        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });
        expect(unlockFn).toHaveBeenCalledTimes(2);
    });

    it("clears an unparseable period-key store and keeps persisting", async () => {
        localStorage.setItem("dca.periodKeys.garbage", "not json");
        localStorage.setItem("unrelated", "kept");
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        let root = await setupArticle("article-1", [premiumBody]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        root = await setupArticle("article-2", [premiumSidebar]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(localStorage.getItem("dca.periodKeys.garbage")).toBeNull();
        expect(localStorage.getItem("unrelated")).toBe("kept");
    });

    it("keeps keys in memory for the call when the store cannot be cleared", async () => {
        localStorage.setItem("dca.periodKeys.garbage", "not json");
        const removeItem = vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
            throw new DOMException("blocked", "SecurityError");
        });
        try {
            const root = await setupArticle("article-1", [premiumBody]);
            const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

            expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
            expect(unlockFn).toHaveBeenCalledTimes(1);
        } finally {
            removeItem.mockRestore();
        }
    });
});

describe("v1 request body", () => {
    it("merges additionalBody into the v1 unlock request", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        await client({ unlockFn, wrapKeyCache: false }).processPage({
            root,
            shareToken: null,
            additionalBody: { paywall: "pw-main", attribution: { strategyId: "str-1" } },
        });

        const body = unlockFn.mock.calls[0]![1] as Record<string, any>;
        expect(body).toMatchObject({
            version: "1",
            issuerName: ISSUER,
            keyId: KEY_ID,
            paywall: "pw-main",
            attribution: { strategyId: "str-1" },
        });
        expect(typeof body.resourceJWT).toBe("string");
        expect(body.sealed.periodKeys.length).toBeGreaterThan(0);
    });

    it("lets additionalBody override request members, as under 0.10", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = vi.fn().mockRejectedValue(new Error("stop"));

        await expect(
            client({ unlockFn, wrapKeyCache: false }).processPage({
                root,
                shareToken: null,
                additionalBody: { resourceJWT: "host-supplied" },
            }),
        ).rejects.toThrow("stop");

        expect(unlockFn.mock.calls[0]![1]).toMatchObject({ resourceJWT: "host-supplied" });
    });

    it("clientBound offers an ECDH P-256 public key and no private member", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = vi.fn().mockRejectedValue(new Error("stop"));

        await expect(
            client({ unlockFn, clientBound: true, wrapKeyCache: false }).processPage({ root, shareToken: null }),
        ).rejects.toThrow("stop");

        const offer = (unlockFn.mock.calls[0]![1] as Record<string, any>).clientPublicKey;
        expect(offer).toMatchObject({ kty: "EC", crv: "P-256" });
        expect(offer.d).toBeUndefined();
    });
});

describe("v1 opening failures", () => {
    it("rejects at stage decrypt when a delivered key does not open the item", async () => {
        const root = await setupArticle("ads-v1-tampered", [premiumBody]);
        const sealed = root.querySelector("script.dca-sealed-content")!;
        const records = JSON.parse(sealed.textContent!) as Array<{ contentName: string; content: string }>;
        records[0]!.content = (records[0]!.content[0] === "A" ? "B" : "A") + records[0]!.content.slice(1);
        sealed.textContent = JSON.stringify(records);
        const events: Array<Record<string, unknown>> = [];
        const onError = (e: Event) => events.push((e as CustomEvent).detail);
        document.addEventListener("dca:error", onError);

        const err: any = await client({ unlockFn: issuerUnlockFn({ contentNames: ["bodytext"] }), wrapKeyCache: false })
            .processPage({ root, shareToken: null })
            .then(() => null, (e: unknown) => e);
        document.removeEventListener("dca:error", onError);

        expect(err.code).toBe("decrypt_failed");
        expect(events).toMatchObject([{ contentId: "ads-v1-tampered", stage: "decrypt" }]);
    });
});

describe("v1 client-bound transport", () => {
    it("opens items end to end with ECDH-P256 client-bound keys, kept in memory only", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const reader = client({ unlockFn, clientBound: true });

        let root = await setupArticle("article-1", [premiumBody]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
        // The same request, answered again: the issuer wrapped the keys for this client.
        const answer = await issuerAnswer(unlockFn.mock.calls[0]![1], { accessGroups: ["premium"] });
        expect(answer.body.transport).toMatchObject({ method: "ECDH-P256" });

        // Another article in the same group opens from the held client-bound period key.
        root = await setupArticle("article-2", [premiumSidebar]);
        expect(await reader.processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(Object.keys(localStorage)).toEqual([]);
    });

    it("rejects with dca_not_delivered when the issuer answers a client-bound offer directly", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"], directOnly: true });

        const err: any = await client({ unlockFn, clientBound: true, wrapKeyCache: false })
            .processPage({ root, shareToken: null })
            .then(() => null, (e: unknown) => e);

        expect(err.code).toBe("dca_not_delivered");
        expect(err.details.unlock.status).toBe(200);
        expect(err.details.unlock.issues.length).toBeGreaterThan(0);
    });

    it("generates a new key pair after a failed attempt", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const generateKey = vi
            .spyOn(crypto.subtle, "generateKey")
            .mockRejectedValueOnce(new DOMException("no entropy", "OperationError"));
        try {
            const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
            const reader = client({ unlockFn, clientBound: true, wrapKeyCache: false });

            await expect(reader.processPage({ root, shareToken: null })).rejects.toThrow("no entropy");
            expect(await reader.processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });
            expect(unlockFn).toHaveBeenCalledTimes(1);
        } finally {
            generateKey.mockRestore();
        }
    });

    it("presents a share grant client-bound, with the same key pair", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const token = await publisher.createShareGrant({
            resourceId: "article-1",
            contentNames: ["bodytext"],
            expiresInSeconds: 3600,
        });
        const unlockFn = vi.fn().mockRejectedValue(Object.assign(new Error("401"), { status: 401 }));
        const shareFetch = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
            const answer = await issuerAnswer(JSON.parse(String(init!.body)), { contentNames: ["bodytext"] });
            return new Response(JSON.stringify(answer.body), {
                status: answer.status,
                headers: { "content-type": "application/json" },
            });
        });

        const content = await client({ unlockFn, shareFetch, clientBound: true, wrapKeyCache: false }).processPage({
            root,
            shareToken: token,
        });

        expect(content).toEqual({ bodytext: BODY });
        const ordinaryOffer = (unlockFn.mock.calls[0]![1] as Record<string, any>).clientPublicKey;
        const grantOffer = JSON.parse(String(shareFetch.mock.calls[0]![1]!.body)).clientPublicKey;
        expect(grantOffer).toMatchObject({ kty: "EC", crv: "P-256" });
        expect(grantOffer).toEqual(ordinaryOffer);
    });
});

describe("v1 share grants", () => {
    /** A shareFetch that admits only `Bearer <token>`, then answers for the granted names. */
    function grantFetch(token: string, grant: Grant) {
        return vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
            const headers = init!.headers as Record<string, string>;
            if (headers.Authorization !== `Bearer ${token}`) return new Response(null, { status: 401 });
            const answer = await issuerAnswer(JSON.parse(String(init!.body)), grant);
            return new Response(JSON.stringify(answer.body), {
                status: answer.status,
                headers: { "content-type": "application/json" },
            });
        });
    }

    it("presents the grant as Bearer via shareFetch, after the ordinary unlock fails", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const token = await publisher.createShareGrant({
            resourceId: "article-1",
            contentNames: ["bodytext"],
            expiresInSeconds: 3600,
        });
        const unlockFn = vi.fn().mockRejectedValue(Object.assign(new Error("401"), { status: 401 }));
        const fetch = vi.fn();
        const shareFetch = grantFetch(token, { contentNames: ["bodytext"] });

        const content = await client({ unlockFn, fetch, shareFetch, wrapKeyCache: false }).processPage({
            root,
            shareToken: token,
        });

        expect(content).toEqual({ bodytext: BODY });
        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(fetch).not.toHaveBeenCalled();
        expect(shareFetch).toHaveBeenCalledTimes(1);
        const [url, init] = shareFetch.mock.calls[0]!;
        expect(url).toBe(UNLOCK_URL);
        expect(init!.credentials).toBe("omit");
        expect(JSON.parse(String(init!.body)).sealed.periodKeys).toBeUndefined();
        // unlockFn saw only the ordinary request, never the grant.
        expect(JSON.stringify(unlockFn.mock.calls)).not.toContain(token);
    });

    it("asks the grant only for the names the ordinary unlock left locked", async () => {
        const root = await setupArticle("article-1", [premiumBody, plusFactbox]);
        const token = await publisher.createShareGrant({
            resourceId: "article-1",
            contentNames: ["factbox"],
            expiresInSeconds: 3600,
        });
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const shareFetch = grantFetch(token, { contentNames: ["factbox"] });

        const content = await client({ unlockFn, shareFetch, wrapKeyCache: false }).processPage({
            root,
            shareToken: token,
        });

        expect(content).toEqual({ bodytext: BODY, factbox: FACTBOX });
        const sealed = JSON.parse(String(shareFetch.mock.calls[0]![1]!.body)).sealed;
        expect(sealed.contentKeys.map((entry: { contentName: string }) => entry.contentName)).toEqual(["factbox"]);
    });

    it("rejects with dca_not_delivered carrying the grant's refusal", async () => {
        const root = await setupArticle("article-1", [premiumBody, plusFactbox]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const shareFetch = vi.fn(async () => new Response(null, { status: 403 }));
        const events: Array<Record<string, unknown>> = [];
        const onError = (e: Event) => events.push((e as CustomEvent).detail);
        document.addEventListener("dca:error", onError);

        const err: any = await client({ unlockFn, shareFetch, wrapKeyCache: false })
            .processPage({ root, shareToken: "a.b.c" })
            .then(() => null, (e: unknown) => e);
        document.removeEventListener("dca:error", onError);

        expect(err.code).toBe("dca_not_delivered");
        expect(err.details.missing).toEqual(["factbox"]);
        expect(err.details.unlock).toMatchObject({ status: 200, notDelivered: [{ accessGroup: "plus", reason: "denied" }] });
        expect(err.details.grant).toMatchObject({ status: 403 });
        expect(events).toEqual([{ contentId: "article-1", stage: "decrypt", message: err.message }]);
    });

    it("rejects with dca_not_delivered whose cause is the failed grant request", async () => {
        const root = await setupArticle("article-1", [premiumBody, plusFactbox]);
        const networkDown = new TypeError("Failed to fetch");
        const shareFetch = vi.fn().mockRejectedValue(networkDown);

        const err: any = await client({ unlockFn: issuerUnlockFn({ accessGroups: ["premium"] }), shareFetch, wrapKeyCache: false })
            .processPage({ root, shareToken: "a.b.c" })
            .then(() => null, (e: unknown) => e);

        expect(err.code).toBe("dca_not_delivered");
        expect(err.cause).toBe(networkDown);
        expect(err.details.grant).toEqual({ error: networkDown });
    });

    it("does not present the grant when the ordinary unlock opened everything", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });
        const shareFetch = vi.fn();

        await client({ unlockFn, shareFetch, wrapKeyCache: false }).processPage({ root, shareToken: "a.b.c" });

        expect(shareFetch).not.toHaveBeenCalled();
    });

    it("finds the token in ?share= when no shareToken is given", async () => {
        const root = await setupArticle("article-1", [premiumBody]);
        const token = await publisher.createShareGrant({
            resourceId: "article-1",
            contentNames: ["bodytext"],
            expiresInSeconds: 3600,
        });
        window.history.replaceState(null, "", `/articles/article-1?share=${token}`);
        try {
            const unlockFn = vi.fn().mockRejectedValue(new Error("401"));
            const shareFetch = grantFetch(token, { contentNames: ["bodytext"] });

            const content = await client({ unlockFn, shareFetch, wrapKeyCache: false }).processPage({ root });

            expect(content).toEqual({ bodytext: BODY });
        } finally {
            window.history.replaceState(null, "", "/articles/article-1");
        }
    });
});

describe("v1 pages per root", () => {
    it("places each article's content under its own root on a two-article page", async () => {
        document.body.innerHTML =
            (await articleMarkup("article-1", [premiumBody])) +
            (await articleMarkup("article-2", [{ ...premiumBody, value: SIDEBAR }]));
        const [first, second] = Array.from(document.querySelectorAll("article"));
        const reader = client({ unlockFn: issuerUnlockFn({ accessGroups: ["premium"] }), wrapKeyCache: false });

        const content = await reader.processPage({ root: second!, shareToken: null });
        const rendered = reader.renderToPage(content, second!);

        expect(rendered).toEqual(new Set(["bodytext"]));
        expect(second!.querySelector("[data-dca-content-name]")!.innerHTML).toBe(SIDEBAR);
        expect(first!.querySelector("[data-dca-content-name]")!.innerHTML).toBe("teaser");
    });

    it("refuses a root holding two dca-data carriers", async () => {
        document.body.innerHTML =
            (await articleMarkup("article-1", [premiumBody])) + (await articleMarkup("article-2", [premiumBody]));
        const unlockFn = vi.fn();

        await expect(
            client({ unlockFn, wrapKeyCache: false }).processPage({ root: document.body, shareToken: null }),
        ).rejects.toThrow(/exactly one/);
        expect(unlockFn).not.toHaveBeenCalled();
    });

    it("detects the page form per root: v1 and 0.10 articles side by side", async () => {
        const legacy = `<article publisher-content-id="legacy-1"><script class="dca-manifest" type="application/json">${JSON.stringify({
            version: "0.10",
            resourceJWT: "fake.jwt.token",
            content: {
                bodytext: { contentType: "text/html", iv: "AAAA", aad: "a", ciphertext: "x", wrappedContentKey: [] },
            },
            issuers: {
                [ISSUER]: {
                    unlockUrl: "https://legacy.acme-issuer.example/unlock",
                    keyId: "k1",
                    keys: [{ contentName: "bodytext", scope: "bodytext", contentKey: "ck" }],
                },
            },
        })}</script><div data-dca-content-name="bodytext">teaser</div></article>`;
        document.body.innerHTML = legacy + (await articleMarkup("article-1", [premiumBody]));
        const [legacyRoot, v1Root] = Array.from(document.querySelectorAll("article"));
        const v1Unlock = issuerUnlockFn({ accessGroups: ["premium"] });

        expect(DcaClient.hasDcaContent(v1Root)).toBe(true);
        expect(DcaClient.hasDcaContent(legacyRoot)).toBe(true);
        expect(await client({ unlockFn: v1Unlock, wrapKeyCache: false }).processPage({ root: v1Root, shareToken: null }))
            .toEqual({ bodytext: BODY });

        const legacyUnlock = vi.fn().mockResolvedValue({ keys: [] });
        await expect(
            client({ unlockFn: legacyUnlock, wrapKeyCache: false }).processPage({ root: legacyRoot, shareToken: null }),
        ).rejects.toThrow('DCA: no key provided for "bodytext"');
        expect(legacyUnlock.mock.calls[0]![0]).toBe("https://legacy.acme-issuer.example/unlock");
        expect(legacyUnlock.mock.calls[0]![1]).toMatchObject({ resourceJWT: "fake.jwt.token", keys: expect.any(Array) });
    });
});

describe("v1 ad lifecycle", () => {
    async function capture(name: string, fn: () => Promise<unknown>) {
        const details: Array<Record<string, unknown>> = [];
        const handler = (e: Event) => details.push((e as CustomEvent).detail);
        document.addEventListener(name, handler);
        try {
            await fn().catch(() => undefined);
        } finally {
            document.removeEventListener(name, handler);
        }
        return details;
    }

    it("unlocked: dca:rendered for the article after placement", async () => {
        const root = await setupArticle("ads-v1-rendered", [
            { name: "bodytext", value: `${BODY}<div data-dca-ad="in-article-1"></div>`, accessGroups: ["premium"] },
        ]);
        const reader = client({ unlockFn: issuerUnlockFn({ accessGroups: ["premium"] }), wrapKeyCache: false });

        const details = await capture("dca:rendered", async () =>
            reader.renderToPage(await reader.processPage({ root, shareToken: null }), root),
        );

        expect(details).toEqual([{ contentId: "ads-v1-rendered", emission: 1, slots: ["in-article-1"] }]);
    });

    it("locked: dca:locked with reason no-access, and no unlock", async () => {
        const root = await setupArticle("ads-v1-locked", [premiumBody]);
        const unlockFn = vi.fn();
        const reader = client({ unlockFn, accessCheck: async () => ({ hasAccess: false }) });

        const details = await capture("dca:locked", () => reader.processPage({ root, shareToken: null }));

        expect(details).toEqual([{ contentId: "ads-v1-locked", reason: "no-access" }]);
        expect(unlockFn).not.toHaveBeenCalled();
    });

    it("error: dca:error with stage unlock when the issuer refuses", async () => {
        const root = await setupArticle("ads-v1-error", [premiumBody]);
        const reader = client({ unlockFn: vi.fn().mockRejectedValue(new Error("DCA unlock failed: 403")), wrapKeyCache: false });

        const details = await capture("dca:error", () => reader.processPage({ root, shareToken: null }));

        expect(details).toEqual([{ contentId: "ads-v1-error", stage: "unlock", message: "DCA unlock failed: 403" }]);
    });

    it("error: names the article's contentId when processPage reads the whole document", async () => {
        const article = await setupArticle("ads-v1-document", [premiumBody]);
        const onArticle = vi.fn();
        article.addEventListener("dca:error", onArticle);
        const reader = client({ unlockFn: vi.fn().mockRejectedValue(new Error("DCA unlock failed: 403")), wrapKeyCache: false });

        const details = await capture("dca:error", () => reader.processPage({ shareToken: null }));

        expect(details).toEqual([{ contentId: "ads-v1-document", stage: "unlock", message: "DCA unlock failed: 403" }]);
        // Dispatched on the article element, as for 0.10.
        expect(onArticle).toHaveBeenCalledTimes(1);
    });

    it("observe() processes and places a v1 article added later", async () => {
        const reader = client({ unlockFn: issuerUnlockFn({ accessGroups: ["premium"] }), wrapKeyCache: false });
        const observer = reader.observe(document.body, { shareToken: null });
        try {
            const rendered = new Promise((resolve) => document.addEventListener("dca:rendered", resolve, { once: true }));
            document.body.insertAdjacentHTML("beforeend", await articleMarkup("observed-1", [premiumBody]));
            await rendered;
        } finally {
            observer.disconnect();
        }

        expect(document.querySelector("[data-dca-content-name]")!.innerHTML).toBe(BODY);
    });

    it("error: dca:error with stage parse on an unreadable carrier", async () => {
        document.body.innerHTML = `<article publisher-content-id="ads-v1-parse"><script class="dca-data" type="application/json">{not json</script></article>`;
        const root = document.querySelector("article")!;
        const unlockFn = vi.fn();

        const details = await capture("dca:error", () => client({ unlockFn }).processPage({ root, shareToken: null }));

        expect(details).toMatchObject([{ contentId: "ads-v1-parse", stage: "parse" }]);
        expect(unlockFn).not.toHaveBeenCalled();
    });
});
