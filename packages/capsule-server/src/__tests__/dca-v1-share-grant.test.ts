/**
 * createShareGrant: a `dca-share+jwt` recipient grant
 * (docs/spec-profile--recipient-grant-unlock.md), checked with the vendored
 * verifier under issuer-local onboarding of the publisher's public key.
 */

import { describe, it, expect, beforeAll } from "vitest";

import { createDcaPublisherWithSources, type DcaShareGrantInput } from "../dca-publisher";
import { verifySignedRecipientGrant } from "../vendor/dca/extensions/recipient-grant/signedGrant.js";
import { decodeJwt, ecdhPair, ecdsaPair, ecdsaPublicKey, toB64u, utf8, type PemPair } from "./support/dca-v1";

const ORIGIN = "https://www.acme-news.example";
const KID = "sign-2026-12";
const NOW = new Date("2025-10-23T14:20:00.000Z");
const IAT = NOW.getTime() / 1000;

let signer: PemPair;
let issuer: PemPair;

beforeAll(async () => {
    [signer, issuer] = await Promise.all([ecdsaPair(), ecdhPair()]);
});

function publisher(signingKeyPem = signer.privateKeyPem) {
    return createDcaPublisherWithSources(
        {
            origin: ORIGIN,
            signingKeyPem,
            signingKid: KID,
            issuers: [{ issuerName: "sesamy", keyId: "enc-1", publicKeyPem: issuer.publicKeyPem }],
        },
        { clock: { now: () => new Date(NOW.getTime()) } },
    );
}

async function mint(overrides: Partial<DcaShareGrantInput> = {}) {
    return (await publisher()).createShareGrant({
        resourceId: "article-123",
        contentNames: ["bodytext"],
        expiresInSeconds: 3600,
        ...overrides,
    });
}

/** The issuer's trusted onboarding of this publisher's grant key. */
async function verify(token: string, nowMs: number, extra: { audience?: string; publicKeyPem?: string } = {}) {
    return verifySignedRecipientGrant(
        token,
        {
            keys: {
                [ORIGIN]: {
                    [KID]: {
                        key: await ecdsaPublicKey(extra.publicKeyPem ?? signer.publicKeyPem),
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
            ...(extra.audience ? { audience: extra.audience } : {}),
        },
        { nowMs },
    );
}

describe("createShareGrant", () => {
    it("mints a dca-share+jwt with the profile's claims, signed with the publisher key and kid", async () => {
        const token = await mint();
        const { header, payload } = decodeJwt(token);
        expect(header).toEqual({ typ: "dca-share+jwt", alg: "ES256", kid: KID });
        expect(Object.keys(payload).sort()).toEqual(["contentNames", "exp", "iat", "jti", "publisher", "sub"]);
        expect(payload.publisher).toBe(ORIGIN);
        expect(payload.sub).toBe("article-123");
        expect(payload.contentNames).toEqual(["bodytext"]);
        expect(payload.iat).toBe(IAT);
        expect(payload.exp).toBe(IAT + 3600);
        expect(payload.jti).toMatch(/^[A-Za-z0-9_-]{22,256}$/);

        expect(await verify(token, NOW.getTime() + 1000)).toEqual({
            purpose: "recipient-unlock",
            issuerId: "sesamy",
            publisherRegistrationId: "acme-news",
            resourceId: "article-123",
            contentNames: ["bodytext"],
            notBeforeMs: IAT * 1000,
            expiresAtMs: (IAT + 3600) * 1000,
            revoked: false,
        });
    });

    it("expiresAt sets exp to that instant, in whole seconds", async () => {
        const token = await mint({ expiresInSeconds: undefined, expiresAt: new Date(NOW.getTime() + 7 * 24 * 3600 * 1000 + 999) });
        expect(decodeJwt(token).payload.exp).toBe(IAT + 7 * 24 * 3600);
    });

    it("carries the profile's optional nbf, iss and aud when given", async () => {
        const token = await mint({
            notBefore: new Date(NOW.getTime() + 60 * 1000),
            issuingAuthority: "sesamy",
            audience: "sesamy-unlock",
        });
        const { payload } = decodeJwt(token);
        expect(payload.nbf).toBe(IAT + 60);
        expect(payload.iss).toBe("sesamy");
        expect(payload.aud).toBe("sesamy-unlock");
        expect(await verify(token, (IAT + 60) * 1000, { audience: "sesamy-unlock" })).not.toBeNull();
        expect(await verify(token, (IAT + 60) * 1000 - 1, { audience: "sesamy-unlock" })).toBeNull();
        expect(await verify(token, (IAT + 60) * 1000, { audience: "another-app" })).toBeNull();
    });

    it("each grant has a fresh jti", async () => {
        const [a, b] = await Promise.all([mint(), mint()]);
        expect(decodeJwt(a).payload.jti).not.toBe(decodeJwt(b).payload.jti);
    });

    it("an expired grant does not verify", async () => {
        const token = await mint();
        expect(await verify(token, (IAT + 3600) * 1000 - 1)).not.toBeNull();
        expect(await verify(token, (IAT + 3600) * 1000)).toBeNull();
    });

    it("a tampered payload or signature does not verify", async () => {
        const token = await mint();
        const [header, payload, signature] = token.split(".");
        const widened = { ...decodeJwt(token).payload, contentNames: ["bodytext", "sidebar"] };
        const tamperedPayload = `${header}.${toB64u(utf8(JSON.stringify(widened)))}.${signature}`;
        expect(await verify(tamperedPayload, NOW.getTime() + 1000)).toBeNull();
        const flipped = signature.startsWith("A") ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
        expect(await verify(`${header}.${payload}.${flipped}`, NOW.getTime() + 1000)).toBeNull();
    });

    it("a grant signed with another key does not verify under the publisher's key", async () => {
        const other = await ecdsaPair();
        const token = await (await publisher(other.privateKeyPem)).createShareGrant({
            resourceId: "article-123",
            contentNames: ["bodytext"],
            expiresInSeconds: 3600,
        });
        expect(await verify(token, NOW.getTime() + 1000)).toBeNull();
        expect(await verify(token, NOW.getTime() + 1000, { publicKeyPem: other.publicKeyPem })).not.toBeNull();
    });

    it("refuses an input the profile does not admit", async () => {
        await expect(mint({ expiresAt: new Date(NOW.getTime() + 1000) })).rejects.toThrow(/exactly one of/);
        await expect(mint({ expiresInSeconds: undefined })).rejects.toThrow(/exactly one of/);
        for (const expiresInSeconds of [0, -60, 1.5, Number.NaN, Number.MAX_VALUE]) {
            await expect(mint({ expiresInSeconds }), String(expiresInSeconds)).rejects.toThrow(
                /expiresInSeconds must be a positive whole number/,
            );
        }
        for (const expiresAt of [NOW, new Date(NOW.getTime() - 1000), new Date(Number.NaN)]) {
            await expect(mint({ expiresInSeconds: undefined, expiresAt }), String(expiresAt)).rejects.toThrow(
                /expiresAt must be a Date in the future/,
            );
        }
        await expect(mint({ contentNames: [] })).rejects.toThrow();
        await expect(mint({ contentNames: ["bodytext", "bodytext"] })).rejects.toThrow();
        await expect(
            mint({ contentNames: Array.from({ length: 65 }, (_, index) => `item${index}`) }),
        ).rejects.toThrow();
        await expect(mint({ resourceId: "" })).rejects.toThrow();
    });
});
