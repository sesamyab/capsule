/**
 * Replays the upstream Sealer factory records (repository root test-fixtures/dca-v1/fixtures/v1/
 * reference/protocol-regressions/seal-factory-*.json) twice:
 *
 * - through the vendored reference publisher entry, with the record's fixed
 *   period keys, so a change to the vendored bytes or a wrong .d.ts shows up;
 * - through createDcaPublisher (its internal test-sources factory) with the
 *   test clock and random stream. The
 *   content-key-only record routes through unchanged. The period-key records
 *   fix random period keys, which the wrapper cannot express: it derives them
 *   canonically from periodKeySecret. Those two replay with a fixed secret and
 *   expect the canonical period keys in place of the fixed ones; every other
 *   recorded value is the same.
 *
 * Expected values come from the record and an independent WebCrypto
 * implementation of the spec (support/dca-v1.ts), never from the reference.
 * Everything deterministic is compared byte for byte: the signed header and
 * payload segments, every sealed item, every period-key wrap. ECDSA
 * signatures and envelopes are randomized by the platform, so those are
 * verified and opened instead.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createPublisher, type IssuerConfig, type Render } from "../vendor/dca/integration-publisher/createPublisher.js";
import { createDcaPublisherWithSources } from "../dca-publisher";
import {
    importEcdhP256PublicKey,
    importEcdsaP256PrivateKey,
    importRsaPublicKey,
    type WebCryptoKey,
} from "../web-crypto";
import {
    aesGcm,
    bindOf,
    canonicalPeriodKey,
    contentAad,
    decodeJwt,
    decodeTagged,
    ecdsaPublicKey,
    openEcdhEnvelope,
    openRsaEnvelope,
    toB64u,
    toHex,
    utf8,
    wrapNonce,
} from "./support/dca-v1";

const FIXTURE_DIR = fileURLToPath(
    new URL("../../../../test-fixtures/dca-v1/fixtures/v1/reference/protocol-regressions/", import.meta.url),
);

function loadRecord(name: string): any {
    return decodeTagged(JSON.parse(readFileSync(`${FIXTURE_DIR}${name}.json`, "utf8")));
}

const RECORDS = [
    "seal-factory-content-key-only",
    "seal-factory-period-keys",
    "seal-factory-mixed-issuers",
];

/** A random source that answers each draw with the next bytes of the stream. */
function streamRandom(stream: Uint8Array) {
    let at = 0;
    return {
        bytes(n: number): Uint8Array {
            if (at + n > stream.length) throw new Error("the render drew past the end of the stream");
            const out = stream.slice(at, at + n);
            at += n;
            return out;
        },
        consumed: () => at,
    };
}

/** The record's calls as one render input: the resource and its items. */
function renderOf(record: any) {
    const calls: [string, any[]][] = record.input.calls;
    const [, [resourceId, data]] = calls.find(([member]) => member === "resource")!;
    const items = calls
        .filter(([member]) => member === "content")
        .map(([, [name, value, contentType, options]]) => ({ name, value, contentType, ...options }));
    return { resourceId, data, items };
}

type PeriodKeyOf = (accessGroup: string, t: string) => Promise<Uint8Array>;

async function vendoredRender(record: any): Promise<{ rendered: Render; consumed: number }> {
    const { setup } = record.input;
    const random = streamRandom(setup.randomStream);
    const signingKeys: Record<string, WebCryptoKey> = {};
    for (const [kid, pem] of Object.entries<string>(setup.testKeyDocuments.signingKeys)) {
        signingKeys[kid] = await importEcdsaP256PrivateKey(pem);
    }
    const issuers: IssuerConfig[] = await Promise.all(
        setup.issuers.map(async (issuer: any) => {
            const pem = setup.testKeyDocuments.issuerPublicKeys[issuer.keyId];
            const publicKey =
                issuer.algorithm === "ecdh-p256" ? await importEcdhP256PublicKey(pem) : await importRsaPublicKey(pem);
            return { ...issuer, publicKey };
        }),
    );
    const fixed = setup.fixedPeriodKeys as Record<string, Record<string, Uint8Array>> | undefined;
    const publisher = createPublisher({
        origin: setup.origin,
        signingKid: setup.signingKid,
        signingKeys,
        issuers,
        clock: { now: () => new Date(setup.fixedInstant.getTime()) },
        random,
        issuerSupplyPlanFor: (issuer) => setup.issuerSupplyPlans[issuer.issuerName],
        ...(fixed
            ? {
                  periodKeySupply: {
                      async derive(accessGroup: string, t: string) {
                          const key = fixed[accessGroup]?.[t];
                          if (!key) throw new Error(`no fixed period key at ${accessGroup} ${t}`);
                          return key;
                      },
                  },
              }
            : {}),
    });
    const rendered = await publisher.publish(renderOf(record));
    return { rendered, consumed: random.consumed() };
}

/** Check one render against the record; period keys are the ones periodKeyOf names. */
async function checkRender(record: any, rendered: Render, consumed: number, periodKeyOf: PeriodKeyOf) {
    const { input, expected } = record;
    const { setup } = input;
    const { dcaData, sealedContent } = rendered;
    const draws: any[] = expected.draws;
    const drawOf = (kind: string, contentName?: string): Uint8Array =>
        draws.find((draw) => draw.draw === kind && draw.contentName === contentName).bytes;

    // The draws cover the stream, and the render drew exactly the stream.
    let offset = 0;
    for (const draw of draws) {
        expect(draw.offset).toBe(offset);
        expect(toHex(draw.bytes)).toBe(toHex(setup.randomStream.subarray(offset, offset + draw.length)));
        offset += draw.length;
    }
    expect(offset).toBe(setup.randomStream.length);
    expect(consumed).toBe(setup.randomStream.length);
    expect(draws).toHaveLength(1 + Object.keys(expected.content).length);

    // The signed resource, byte for byte, and the signature over it.
    expect(dcaData.version).toBe("1");
    const [headerSegment, payloadSegment] = dcaData.resourceJWT.split(".");
    expect(headerSegment).toBe(toB64u(utf8(JSON.stringify({ alg: "ES256", typ: "JWT", kid: setup.signingKid }))));
    expect(payloadSegment).toBe(toB64u(utf8(JSON.stringify(expected.resource))));
    expect(dcaData.resource).toEqual(expected.resource);
    const jwt = decodeJwt(dcaData.resourceJWT);
    expect(jwt.payload.renderId).toBe(toB64u(drawOf("renderId")));
    expect(
        await globalThis.crypto.subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            await ecdsaPublicKey(expected.signingPublicKey),
            jwt.signature,
            utf8(jwt.signingInput),
        ),
    ).toBe(true);
    const renderId: string = jwt.payload.renderId;

    // Each item: its AAD, its ciphertext and its wraps, byte for byte.
    const { items } = renderOf(record);
    expect(dcaData.contentData.map((item) => item.contentName)).toEqual(Object.keys(expected.content));
    expect(Object.keys(sealedContent)).toEqual(Object.keys(expected.content));
    const labels = Object.keys(setup.fixedPeriodKeys?.[Object.keys(setup.fixedPeriodKeys)[0]] ?? {});
    for (const [contentName, { aad, plaintext }] of Object.entries<any>(expected.content)) {
        const item: any = dcaData.contentData.find((entry) => entry.contentName === contentName);
        expect("nonce" in item).toBe(false);
        expect("aad" in item).toBe(false);
        expect(toHex(contentAad(renderId, contentName))).toBe(toHex(aad));
        const contentKey = drawOf("contentKey", contentName);
        const sealed = await aesGcm("encrypt", contentKey, new Uint8Array(12), utf8(plaintext), aad);
        expect(sealedContent[contentName]).toBe(toB64u(sealed));

        const groups: string[] = items.find((entry) => entry.name === contentName)!.accessGroups ?? [];
        expect((item.keys ?? []).map((entry: any) => `${entry.accessGroup} ${entry.period}`)).toEqual(
            groups.flatMap((group) => labels.map((t) => `${group} ${t}`)),
        );
        for (const entry of item.keys ?? []) {
            expect(Object.keys(entry).sort()).toEqual(["accessGroup", "key", "period"]);
            const nonce = await wrapNonce(renderId, contentName, entry.accessGroup, entry.period);
            const wrapped = await aesGcm("encrypt", await periodKeyOf(entry.accessGroup, entry.period), nonce, contentKey);
            expect(entry.key).toBe(toB64u(wrapped));
        }
    }

    // Each issuer block in config order; each envelope opens at its BIND to its key.
    expect(dcaData.issuerData.map((block) => [block.issuerName, block.keyId])).toEqual(
        setup.issuers.map((issuer: any) => [issuer.issuerName, issuer.keyId]),
    );
    const envelopes = dcaData.issuerData.flatMap((block) => [
        ...(block.sealed.contentKeys ?? []).map(({ contentName, key }) => ({
            at: { issuerName: block.issuerName, contentName },
            envelope: key,
            keyId: block.keyId,
        })),
        ...(block.sealed.periodKeys ?? []).map(({ accessGroup, period, key }) => ({
            at: { issuerName: block.issuerName, accessGroup, t: period },
            envelope: key,
            keyId: block.keyId,
        })),
    ]);
    expect(envelopes).toHaveLength(expected.envelopes.length);
    for (const { at, envelope, keyId } of envelopes) {
        const recorded = expected.envelopes.filter((entry: any) =>
            (["issuerName", "contentName", "accessGroup", "t"] as const).every(
                (member) => entry[member] === (at as any)[member],
            ),
        );
        expect(recorded).toHaveLength(1);
        expect(recorded[0].bind).toBe(bindOf(renderId, at));
        const key =
            "contentName" in at ? drawOf("contentKey", at.contentName) : await periodKeyOf(at.accessGroup!, at.t!);
        const algorithm = setup.issuers.find((issuer: any) => issuer.issuerName === at.issuerName).algorithm;
        const open = algorithm === "rsa-oaep" ? openRsaEnvelope : openEcdhEnvelope;
        const opened = await open(envelope, recorded[0].bind, expected.issuerPrivateKeys[keyId]);
        expect(toB64u(opened)).toBe(toB64u(key));
    }
}

describe("upstream Sealer factory records through the vendored publisher", () => {
    for (const name of RECORDS) {
        it(`${name} replays byte for byte`, async () => {
            const record = loadRecord(name);
            const fixed = record.input.setup.fixedPeriodKeys;
            const { rendered, consumed } = await vendoredRender(record);
            await checkRender(record, rendered, consumed, async (group, t) => fixed[group][t]);
            // The recorded period-key envelopes open to the fixed keys, so the
            // fixed-key replay matches the record's opensTo exactly.
            for (const entry of record.expected.envelopes.filter((e: any) => e.accessGroup)) {
                expect(toB64u(entry.opensTo)).toBe(toB64u(fixed[entry.accessGroup][entry.t]));
            }
        });
    }
});

describe("upstream Sealer factory records through createDcaPublisher", () => {
    // Any fixed 32 bytes: the period keys are then the canonical construction's.
    const periodKeySecret = new Uint8Array(32).fill(0x5a);

    for (const name of RECORDS) {
        it(`${name} replays with the test clock and random stream`, async () => {
            const record = loadRecord(name);
            const { setup } = record.input;
            const withPeriodKeys = setup.fixedPeriodKeys !== undefined;
            const random = streamRandom(setup.randomStream);
            const publisher = await createDcaPublisherWithSources(
                {
                    origin: setup.origin,
                    signingKeyPem: setup.testKeyDocuments.signingKeys[setup.signingKid],
                    signingKid: setup.signingKid,
                    ...(withPeriodKeys ? { periodKeySecret: toB64u(periodKeySecret) } : {}),
                    issuers: setup.issuers.map((issuer: any) => ({
                        issuerName: issuer.issuerName,
                        keyId: issuer.keyId,
                        publicKeyPem: setup.testKeyDocuments.issuerPublicKeys[issuer.keyId],
                    })),
                },
                { clock: { now: () => new Date(setup.fixedInstant.getTime()) }, random },
            );
            const rendered = await publisher.render(renderOf(record));
            await checkRender(record, rendered, random.consumed(), (group, t) =>
                canonicalPeriodKey(periodKeySecret, group, { chainsPerDay: 1, periodMinutes: 60 }, t),
            );
        });
    }

    it("infers each issuer's algorithm from its PEM", async () => {
        const record = loadRecord("seal-factory-mixed-issuers");
        const { setup } = record.input;
        const publisher = await createDcaPublisherWithSources(
            {
                origin: setup.origin,
                signingKeyPem: setup.testKeyDocuments.signingKeys[setup.signingKid],
                signingKid: setup.signingKid,
                periodKeySecret: toB64u(periodKeySecret),
                issuers: setup.issuers.map((issuer: any) => ({
                    issuerName: issuer.issuerName,
                    keyId: issuer.keyId,
                    publicKeyPem: setup.testKeyDocuments.issuerPublicKeys[issuer.keyId],
                })),
            },
            { clock: { now: () => new Date(setup.fixedInstant.getTime()) }, random: streamRandom(setup.randomStream) },
        );
        const { dcaData } = await publisher.render(renderOf(record));
        // An RSA envelope is the modulus width, an ECDH one 97 bytes.
        const widths = dcaData.issuerData.map(
            (block) => Buffer.from(block.sealed.contentKeys![0].key, "base64url").length,
        );
        expect(widths).toEqual([97, 256]);
    });
});
