/**
 * @vitest-environment-options {"url": "https://www.acme-news.example/articles/article-1"}
 */
/**
 * Cross-language round trip: the PHP publisher (render.php) renders pages and
 * mints a share grant; the JS reference issuer (capsule-server/test-vendor)
 * opens them, `@sesamy/capsule`'s DcaClient (the vendored reference client)
 * reads the markup and decrypts, and the vendored recipient-grant verifier
 * checks the grant. Nothing here skips: without `php` on the PATH (or
 * PHP_BINARY) every test fails.
 *
 * Run: pnpm --filter @sesamy/capsule exec vitest run --config ../capsule-publisher-php/interop/vitest.config.mjs
 */

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { DcaClient } from "../../capsule-client/src/dca-client";
import {
    decodeJwt,
    ecdhPair,
    ecdsaPair,
    ecdsaPublicKey,
    issuedKeys,
    openContent,
    openingPrivateKey,
    rsaPair,
    toB64u,
    unlockWith,
    unwrapContentKey,
    utf8,
    type OpeningKey,
    type PemPair,
} from "../../capsule-server/src/__tests__/support/dca-v1";
import { createIssuerCore } from "../../capsule-server/test-vendor/dca-issuer/integration-issuer/createIssuerCore.js";
import { KeyDelivery } from "../../capsule-server/test-vendor/dca-issuer/adapter-issuer/KeyDelivery.js";
import * as ecdhIssuerProfile from "../../capsule-server/test-vendor/dca-issuer/extensions/client-bound-transport/core-issuer/ecdhP256.js";
import { verifySignedRecipientGrant } from "../../capsule-server/src/vendor/dca/extensions/recipient-grant/signedGrant.js";

const RENDER_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "render.php");
const ORIGIN = "https://www.acme-news.example";
const KID = "sign-2026-12";
const SECRET = toB64u(new Uint8Array(32).fill(0x2a));

const ISSUERS = {
    sesamy: { keyId: "enc-ecdh", algorithm: "ecdh-p256", unlockUrl: "https://api.acme-issuer.example/unlock" },
    acme_fallback: { keyId: "enc-rsa", algorithm: "rsa-oaep", unlockUrl: "https://fallback.acme-issuer.example/unlock" },
} as const;
type IssuerName = keyof typeof ISSUERS;

const BODY = "<p>The council voted 7-2 to rezone the harbour. Frågor? — </script><!-- \u{1F4F0}</p>";
const SIDEBAR = "<p>The harbour plan goes to a second reading.</p>";
const FACTBOX = "<p>Votes: 7 for, 2 against.</p>";
const BYLINE = "<p>By the ACME desk.</p>";
const PLAINTEXTS: Record<string, string> = { bodytext: BODY, sidebar: SIDEBAR, factbox: FACTBOX, byline: BYLINE };

interface RenderItem {
    name: string;
    value: string;
    contentType?: string;
    accessGroups?: string[];
}
interface PhpRender {
    dcaData: any;
    sealedContent: Record<string, string>;
    markup: string;
}

let signer: PemPair;
let opening: Record<IssuerName, OpeningKey>;
let issuerPublicKeys: Record<IssuerName, string>;

/** Ask PHP to render pages and mint grants. Throws if php cannot run. */
function php(request: { renders?: { resourceId: string; data: unknown; items: RenderItem[] }[]; shareGrants?: unknown[] }) {
    const output = execFileSync(process.env.PHP_BINARY ?? "php", [RENDER_SCRIPT], {
        input: JSON.stringify({
            config: {
                origin: ORIGIN,
                signingKeyPem: signer.privateKeyPem,
                signingKid: KID,
                periodKeySecret: SECRET,
                issuers: (Object.keys(ISSUERS) as IssuerName[]).map((issuerName) => ({
                    issuerName,
                    keyId: ISSUERS[issuerName].keyId,
                    publicKeyPem: issuerPublicKeys[issuerName],
                })),
            },
            ...request,
        }),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "inherit"],
    });
    return JSON.parse(output) as { renders: PhpRender[]; shareGrants: string[] };
}

function renderPhp(resourceId: string, items: RenderItem[]): PhpRender {
    return php({
        renders: [{ resourceId, data: { entitlementScopes: ["sid:acme-plus-monthly"], section: {} }, items }],
    }).renders[0];
}

beforeAll(async () => {
    // jsdom replaces DOMException; the reference's wrong-key miss check needs Node's (see capsule-client dca-v1.test.ts).
    const nodeDomException = await crypto.subtle
        .decrypt(
            { name: "AES-GCM", iv: new Uint8Array(12) },
            await crypto.subtle.importKey("raw", new Uint8Array(16), "AES-GCM", false, ["decrypt"]),
            new Uint8Array(16),
        )
        .then(() => DOMException, (err: Error) => err.constructor);
    vi.stubGlobal("DOMException", nodeDomException);

    const [signing, ecdh, rsa] = await Promise.all([ecdsaPair(), ecdhPair(), rsaPair()]);
    signer = signing;
    issuerPublicKeys = { sesamy: ecdh.publicKeyPem, acme_fallback: rsa.publicKeyPem };
    opening = {
        sesamy: { keyId: ISSUERS.sesamy.keyId, algorithm: "ecdh-p256", privateKeyPem: ecdh.privateKeyPem },
        acme_fallback: { keyId: ISSUERS.acme_fallback.keyId, algorithm: "rsa-oaep", privateKeyPem: rsa.privateKeyPem },
    };
});

afterEach(() => {
    document.body.innerHTML = "";
    localStorage.clear();
});

interface Grant {
    contentNames?: string[];
    accessGroups?: string[];
}

/** The reference issuer's answer to one unlock request, opened with that issuer's private key. */
async function issuerAnswer(request: any, grant: Grant): Promise<{ status: number; body: any }> {
    const issuerName = request.issuerName as IssuerName;
    const { processor, endpoint } = createIssuerCore({
        operatingIssuerNames: [issuerName],
        periodKeyInput: true,
        notDeliveredReport: "complete",
        accessPolicy: {
            decide(_claims, requested) {
                return {
                    contentNames: requested.contentNames.filter((name) => (grant.contentNames ?? []).includes(name)),
                    periodGrants: (grant.accessGroups ?? []).map((accessGroup) => ({
                        accessGroup,
                        periods: requested.periodCoordinates[accessGroup] ?? [],
                    })),
                };
            },
        },
    });
    const key = opening[issuerName];
    const privateKey = await openingPrivateKey(key.algorithm, key.privateKeyPem);
    const registration = {
        kid: KID,
        publicKey: await ecdsaPublicKey(signer.publicKeyPem),
        openingKeys: {
            get: (name: string, keyId: string) =>
                name === issuerName && keyId === key.keyId ? { algorithm: key.algorithm, privateKey } : undefined,
        },
    };
    const admission = (processor as any).admit(JSON.stringify(request));
    if (admission.kind !== "admitted") return (endpoint as any).refusal(admission).response;
    const delivery = new KeyDelivery({
        profile: ecdhIssuerProfile,
        random: { bytes: (n: number) => crypto.getRandomValues(new Uint8Array(n)) },
    });
    const clientBound = admission.request.clientPublicKey !== undefined;
    const view = await delivery.preflight(clientBound ? "client-bound" : "direct", admission.request);
    const result = await (endpoint as any).handleRequest({ request: admission.request, registration });
    if (result.response.status !== 200) return result.response;
    return { status: 200, body: await delivery.prepare(result.response.body, view) };
}

function issuerUnlockFn(grant: Grant) {
    return vi.fn(async (_url: string, body: unknown) => {
        const response = await issuerAnswer(body, grant);
        if (response.status !== 200) {
            throw Object.assign(new Error(`DCA unlock failed: ${response.status}`), { status: response.status });
        }
        return response.body;
    });
}

function client(options: ConstructorParameters<typeof DcaClient>[0] = {}) {
    return new DcaClient({
        unlockUrls: { sesamy: ISSUERS.sesamy.unlockUrl, acme_fallback: ISSUERS.acme_fallback.unlockUrl },
        ...options,
    });
}

function mount(resourceId: string, page: PhpRender, names: string[]): HTMLElement {
    document.body.innerHTML = `<article publisher-content-id="${resourceId}">${page.markup}${names
        .map((name) => `<div data-dca-content-name="${name}">teaser</div>`)
        .join("")}</article>`;
    return document.querySelector(`article[publisher-content-id="${resourceId}"]`)!;
}

const MIXED_ITEMS: RenderItem[] = [
    { name: "bodytext", value: BODY, accessGroups: ["premium"] },
    { name: "sidebar", value: SIDEBAR, accessGroups: ["basic"] },
    { name: "factbox", value: FACTBOX, accessGroups: ["premium", "basic"] },
    { name: "byline", value: BYLINE },
];

describe("a PHP-rendered page opened by the JS reference issuer", () => {
    for (const issuerName of Object.keys(ISSUERS) as IssuerName[]) {
        it(`${issuerName} (${ISSUERS[issuerName].algorithm}) opens every content key and period key, and each decrypts`, async () => {
            const page = renderPhp("article-1", MIXED_ITEMS);
            const { dcaData, sealedContent } = page;
            const renderId = decodeJwt(dcaData.resourceJWT).payload.renderId;

            const result = await unlockWith({
                dcaData,
                issuerName,
                publisherPublicKey: signer.publicKeyPem,
                kid: KID,
                openingKey: opening[issuerName],
                grant: { contentNames: Object.keys(PLAINTEXTS), accessGroups: ["premium", "basic"] },
            });
            expect(result.response.status).toBe(200);
            const { contentKeys, periodKeys } = issuedKeys(result);

            expect(Object.keys(contentKeys).sort()).toEqual(Object.keys(PLAINTEXTS).sort());
            for (const [name, plaintext] of Object.entries(PLAINTEXTS)) {
                expect(await openContent(contentKeys[name], renderId, name, sealedContent[name])).toBe(plaintext);
            }

            expect(Object.keys(periodKeys)).toHaveLength(4);
            let wraps = 0;
            for (const item of dcaData.contentData) {
                for (const entry of item.keys ?? []) {
                    const contentKey = await unwrapContentKey(
                        periodKeys[`${entry.accessGroup} ${entry.period}`],
                        renderId,
                        item.contentName,
                        entry.accessGroup,
                        entry.period,
                        entry.key,
                    );
                    expect(await openContent(contentKey, renderId, item.contentName, sealedContent[item.contentName])).toBe(
                        PLAINTEXTS[item.contentName],
                    );
                    wraps += 1;
                }
            }
            expect(wraps).toBe(8);
        });
    }

    it("a page refuses to open under another issuer's opening key", async () => {
        const { dcaData } = renderPhp("article-1", MIXED_ITEMS);
        const other = await ecdhPair();
        const result = await unlockWith({
            dcaData,
            issuerName: "sesamy",
            publisherPublicKey: signer.publicKeyPem,
            kid: KID,
            openingKey: { ...opening.sesamy, privateKeyPem: other.privateKeyPem },
            grant: { contentNames: ["bodytext"], accessGroups: ["premium"] },
        });
        expect(issuedKeys(result)).toEqual({ contentKeys: {}, periodKeys: {} });
    });
});

describe("a PHP-rendered page read by DcaClient", () => {
    for (const issuerName of Object.keys(ISSUERS) as IssuerName[]) {
        it(`opens every item through ${issuerName} (${ISSUERS[issuerName].algorithm}) on two access groups`, async () => {
            const root = mount("article-1", renderPhp("article-1", MIXED_ITEMS), Object.keys(PLAINTEXTS));
            const unlockFn = issuerUnlockFn({ contentNames: ["byline"], accessGroups: ["premium", "basic"] });

            const content = await client({ unlockFn, wrapKeyCache: false }).processPage({
                root,
                shareToken: null,
                issuerName,
            });

            expect(content).toEqual(PLAINTEXTS);
            expect(unlockFn).toHaveBeenCalledTimes(1);
            expect(unlockFn.mock.calls[0]![0]).toBe(ISSUERS[issuerName].unlockUrl);
        });
    }

    it("a period key from one article opens a second article in the same group without asking again", async () => {
        const unlockFn = issuerUnlockFn({ accessGroups: ["premium"] });

        let root = mount("article-1", renderPhp("article-1", [{ name: "bodytext", value: BODY, accessGroups: ["premium"] }]), [
            "bodytext",
        ]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ bodytext: BODY });

        // A new client and a second PHP render, as after a page navigation. No content-key grant exists.
        root = mount("article-2", renderPhp("article-2", [{ name: "sidebar", value: SIDEBAR, accessGroups: ["premium"] }]), [
            "sidebar",
        ]);
        expect(await client({ unlockFn }).processPage({ root, shareToken: null })).toEqual({ sidebar: SIDEBAR });

        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(Object.keys(localStorage).length).toBeGreaterThan(0);
    });

    it("an item in a group the reader lacks stays locked", async () => {
        const root = mount(
            "article-1",
            renderPhp("article-1", [
                { name: "bodytext", value: BODY, accessGroups: ["premium"] },
                { name: "factbox", value: FACTBOX, accessGroups: ["plus"] },
            ]),
            ["bodytext", "factbox"],
        );
        const err: any = await client({ unlockFn: issuerUnlockFn({ accessGroups: ["premium"] }), wrapKeyCache: false })
            .processPage({ root, shareToken: null })
            .then(() => null, (e: unknown) => e);
        expect(err?.code).toBe("dca_not_delivered");
        expect(err.details.missing).toEqual(["factbox"]);
    });
});

describe("PHP markup under an HTML5 parser", () => {
    it("keeps both carriers inert with dangerous script spellings in the data", () => {
        const fixture = JSON.parse(
            readFileSync(
                join(
                    dirname(fileURLToPath(import.meta.url)),
                    "../../../test-fixtures/dca-v1/fixtures/v1/profiles/dca-profile-html-carrier/script-text/dangerous-script-spellings.json",
                ),
                "utf8",
            ),
        );
        // The fixture's spellings, plus a mixed-case closing tag that does end a script element.
        const data = { ...fixture.input.dcaData.resource.data, closing: "</Script ><!--" };
        const page = php({ renders: [{ resourceId: "article-1", data, items: [{ name: "bodytext", value: BODY }] }] }).renders[0];

        const doc = new DOMParser().parseFromString(
            `<!doctype html><html><body>${page.markup}<p id="page-sentinel">intact</p></body></html>`,
            "text/html",
        );
        const dataCarriers = doc.body.querySelectorAll(".dca-data");
        const sealedCarriers = doc.body.querySelectorAll(".dca-sealed-content");
        expect(dataCarriers).toHaveLength(1);
        expect(sealedCarriers).toHaveLength(1);
        for (const carrier of [dataCarriers[0], sealedCarriers[0]]) {
            expect(carrier.tagName).toBe("SCRIPT");
            expect(carrier.getAttribute("type")).toBe("application/json");
        }
        expect(JSON.parse(dataCarriers[0].textContent!)).toEqual(page.dcaData);
        expect(JSON.parse(dataCarriers[0].textContent!).resource.data).toEqual(data);
        expect(JSON.parse(sealedCarriers[0].textContent!)).toEqual(
            Object.entries(page.sealedContent).map(([contentName, content]) => ({ contentName, content })),
        );
        expect(doc.getElementById("page-sentinel")?.textContent).toBe("intact");
    });
});

describe("a PHP-minted share grant", () => {
    async function verify(token: string, nowMs: number, publicKeyPem = signer.publicKeyPem, audience?: string) {
        return verifySignedRecipientGrant(
            token,
            {
                keys: {
                    [ORIGIN]: {
                        [KID]: {
                            key: await ecdsaPublicKey(publicKeyPem),
                            alg: "ES256",
                            purpose: "recipient-unlock",
                            publisher: ORIGIN,
                            publisherRegistrationId: "acme-news",
                            issuer: "sesamy",
                            maxLifetimeSeconds: 30 * 24 * 3600,
                        },
                    },
                },
                issuerId: "sesamy",
                ...(audience ? { audience } : {}),
            },
            { nowMs },
        );
    }

    it("verifies under the reference recipient-grant verifier, and only for its lifetime and key", async () => {
        const [plain, scoped] = php({
            shareGrants: [
                { resourceId: "article-1", contentNames: ["bodytext", "sidebar"], expiresInSeconds: 3600 },
                {
                    resourceId: "article-1",
                    contentNames: ["bodytext"],
                    expiresInSeconds: 600,
                    issuingAuthority: "sesamy",
                    audience: "sesamy-unlock",
                },
            ],
        }).shareGrants;
        const { header, payload } = decodeJwt(plain);
        expect(header).toEqual({ typ: "dca-share+jwt", alg: "ES256", kid: KID });
        const now = payload.iat * 1000;

        expect(await verify(plain, now)).toEqual({
            purpose: "recipient-unlock",
            issuerId: "sesamy",
            publisherRegistrationId: "acme-news",
            resourceId: "article-1",
            contentNames: ["bodytext", "sidebar"],
            notBeforeMs: payload.iat * 1000,
            expiresAtMs: (payload.iat + 3600) * 1000,
            revoked: false,
        });
        expect(await verify(plain, (payload.iat + 3600) * 1000)).toBeNull();
        expect(await verify(plain, now, (await ecdsaPair()).publicKeyPem)).toBeNull();

        const [h, , s] = plain.split(".");
        const widened = toB64u(utf8(JSON.stringify({ ...payload, contentNames: ["bodytext", "sidebar", "factbox"] })));
        expect(await verify(`${h}.${widened}.${s}`, now)).toBeNull();

        const scopedNow = decodeJwt(scoped).payload.iat * 1000;
        expect(await verify(scoped, scopedNow, signer.publicKeyPem, "sesamy-unlock")).not.toBeNull();
        expect(await verify(scoped, scopedNow, signer.publicKeyPem, "another-app")).toBeNull();
    });
});
