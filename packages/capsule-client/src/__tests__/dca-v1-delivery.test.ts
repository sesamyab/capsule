// @vitest-environment node
/**
 * unlockDcaDelivery without a DOM: real createDcaPublisher output, answered by
 * the test-only reference issuer (capsule-server/test-vendor).
 */

import { beforeAll, describe, expect, it, vi } from "vitest";
import { unlockDcaDelivery } from "../index";
import { createDcaPublisher, type DcaRenderItem } from "../../../capsule-server/src/dca-publisher";
import {
    ecdhPair,
    ecdsaPair,
    ecdsaPublicKey,
    openingPrivateKey,
    type PemPair,
} from "../../../capsule-server/src/__tests__/support/dca-v1";
import { createIssuerCore } from "../../../capsule-server/test-vendor/dca-issuer/integration-issuer/createIssuerCore.js";

const ORIGIN = "https://www.acme-news.example";
const ISSUER = "sesamy";
const UNLOCK_URL = "https://api.acme-issuer.example/unlock";
const options = { publisherOrigin: ORIGIN, unlockUrls: { [ISSUER]: UNLOCK_URL } };

const BODY = "<p>Räksmörgås: the council voted 7-2.</p>";
const SIDEBAR = "<p>The harbour plan goes to a second reading.</p>";

let signer: PemPair;
let opening: PemPair;
let publisher: Awaited<ReturnType<typeof createDcaPublisher>>;

beforeAll(async () => {
    [signer, opening] = await Promise.all([ecdsaPair(), ecdhPair()]);
    publisher = await createDcaPublisher({
        origin: ORIGIN,
        signingKeyPem: signer.privateKeyPem,
        signingKid: "sign-1",
        periodKeySecret: btoa(String.fromCharCode(...new Uint8Array(32).fill(0x2a))),
        issuers: [{ issuerName: ISSUER, keyId: "enc-1", publicKeyPem: opening.publicKeyPem }],
    });
});

const render = (...items: DcaRenderItem[]) =>
    publisher.render({ resourceId: "article-1", data: {}, items });

/** An unlockFn answered by the reference issuer, which grants what the reader holds. */
function issuer(reader: { contentNames?: string[]; accessGroups?: string[] }) {
    return vi.fn(async (_url: string, request: object) => {
        const { endpoint } = createIssuerCore({
            operatingIssuerNames: [ISSUER],
            periodKeyInput: true,
            notDeliveredReport: "complete",
            accessPolicy: {
                decide: (_claims: unknown, requested: any) => ({
                    contentNames: requested.contentNames.filter((name: string) =>
                        reader.contentNames?.includes(name),
                    ),
                    periodGrants: (reader.accessGroups ?? []).map((accessGroup) => ({
                        accessGroup,
                        periods: requested.periodCoordinates[accessGroup] ?? [],
                    })),
                }),
            },
        } as any);
        const privateKey = await openingPrivateKey("ecdh-p256", opening.privateKeyPem);
        const { response } = await (endpoint as any).handleDocument(
            JSON.stringify(request),
            {
                kid: "sign-1",
                publicKey: await ecdsaPublicKey(signer.publicKeyPem),
                openingKeys: { get: () => ({ algorithm: "ecdh-p256", privateKey }) },
            },
            { principal: null, context: {} },
            Date.now(),
        );
        if (response.status !== 200) {
            throw Object.assign(new Error("refused"), { status: response.status });
        }
        return response.body;
    });
}

describe("unlockDcaDelivery", () => {
    it("runs where there is no document", () => {
        expect(typeof document).toBe("undefined");
    });

    it("opens every item the issuer grants, in one request", async () => {
        const unlockFn = issuer({ contentNames: ["bodytext", "sidebar"] });
        const delivery = await render(
            { name: "bodytext", value: BODY },
            { name: "sidebar", value: SIDEBAR },
        );
        expect(await unlockDcaDelivery(delivery, { ...options, unlockFn })).toEqual({
            bodytext: BODY,
            sidebar: SIDEBAR,
        });
        expect(unlockFn).toHaveBeenCalledTimes(1);
        expect(unlockFn.mock.calls[0]![0]).toBe(UNLOCK_URL);
    });

    it("keeps no period keys for the next reader", async () => {
        const item = { name: "bodytext", value: BODY, accessGroups: ["plus"] };
        const subscriber = issuer({ accessGroups: ["plus"] });
        expect(
            await unlockDcaDelivery(await render(item), { ...options, unlockFn: subscriber }),
        ).toEqual({ bodytext: BODY });

        const visitor = issuer({});
        await expect(
            unlockDcaDelivery(await render(item), { ...options, unlockFn: visitor }),
        ).rejects.toThrow();
        expect(visitor).toHaveBeenCalledTimes(1);
    });

    it("rejects with the same error unlockFn threw", async () => {
        const error = Object.assign(new Error("denied"), { status: 401 });
        await expect(
            unlockDcaDelivery(await render({ name: "bodytext", value: BODY }), {
                ...options,
                unlockFn: () => Promise.reject(error),
            }),
        ).rejects.toBe(error);
    });

    it("rejects with dca_not_delivered when only some items are granted", async () => {
        const delivery = await render(
            { name: "bodytext", value: BODY },
            { name: "sidebar", value: SIDEBAR },
        );
        await expect(
            unlockDcaDelivery(delivery, {
                ...options,
                unlockFn: issuer({ contentNames: ["sidebar"] }),
            }),
        ).rejects.toMatchObject({
            code: "dca_not_delivered",
            details: { missing: ["bodytext"], unlock: { status: 200 } },
        });
    });

    it("returns text given as bytes, and rejects bytes that are not text", async () => {
        const unlockFn = issuer({ contentNames: ["scores", "photo"] });
        const scores = {
            name: "scores",
            value: new TextEncoder().encode('{"home":2}'),
            contentType: "application/json",
        };
        expect(await unlockDcaDelivery(await render(scores), { ...options, unlockFn })).toEqual({
            scores: '{"home":2}',
        });

        const photo = { name: "photo", value: new Uint8Array([255]), contentType: "image/jpeg" };
        await expect(
            unlockDcaDelivery(await render(photo), { ...options, unlockFn }),
        ).rejects.toMatchObject({
            code: "dca_not_text",
            details: { contentName: "photo", contentType: "image/jpeg" },
        });
    });

    it("refuses content signed for another origin, without a request", async () => {
        const unlockFn = issuer({ contentNames: ["bodytext"] });
        await expect(
            unlockDcaDelivery(await render({ name: "bodytext", value: BODY }), {
                ...options,
                publisherOrigin: "https://www.other.example",
                unlockFn,
            }),
        ).rejects.toMatchObject({ code: "dca_origin_mismatch" });
        expect(unlockFn).not.toHaveBeenCalled();
    });

    it("refuses an issuer without an unlock URL, without a request", async () => {
        const unlockFn = issuer({ contentNames: ["bodytext"] });
        await expect(
            unlockDcaDelivery(await render({ name: "bodytext", value: BODY }), {
                ...options,
                unlockUrls: {},
                unlockFn,
            }),
        ).rejects.toMatchObject({ code: "bad_config" });
        expect(unlockFn).not.toHaveBeenCalled();
    });

    it("rejects when the ciphertext does not belong to the data", async () => {
        const [delivery, other] = [
            await render({ name: "bodytext", value: BODY }),
            await render({ name: "bodytext", value: BODY }),
        ];
        await expect(
            unlockDcaDelivery(
                { dcaData: delivery.dcaData, sealedContent: other.sealedContent },
                { ...options, unlockFn: issuer({ contentNames: ["bodytext"] }) },
            ),
        ).rejects.toMatchObject({ code: "decrypt_failed" });
    });
});
