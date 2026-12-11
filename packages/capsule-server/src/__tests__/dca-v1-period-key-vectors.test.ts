/**
 * The period keys createDcaPublisher seals equal the static Sesamy vectors in
 * the repository root's test-fixtures/sesamy/period-keys-v1.json, opened
 * through the test-only reference issuer. The file is never regenerated here.
 */

import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createDcaPublisherWithSources } from "../dca-publisher";
import { ecdhPair, ecdsaPair, issuedKeys, labelMinutes, toHex, unlockWith, type PemPair } from "./support/dca-v1";

const VECTORS = JSON.parse(
    readFileSync(fileURLToPath(new URL("../../../../test-fixtures/sesamy/period-keys-v1.json", import.meta.url)), "utf8"),
);

interface Case {
    periodMinutes: number;
    accessGroup: string;
    t: string;
    periodKey: string;
}

let signer: PemPair;
let issuer: PemPair;

beforeAll(async () => {
    [signer, issuer] = await Promise.all([ecdsaPair(), ecdhPair()]);
});

/** Render at the start of period t; return the issued period keys by "group t". */
async function sealedAt(periodMinutes: number, t: string, groups: string[]): Promise<Record<string, string>> {
    const publisher = await createDcaPublisherWithSources(
        {
            origin: "https://www.acme-news.example",
            signingKeyPem: signer.privateKeyPem,
            signingKid: "sign-1",
            periodKeySecret: VECTORS.periodKeySecret,
            periodMinutes,
            issuers: [{ issuerName: "sesamy", keyId: "enc-1", publicKeyPem: issuer.publicKeyPem }],
        },
        { clock: { now: () => new Date(labelMinutes(t) * 60000) } },
    );
    const { dcaData } = await publisher.render({
        resourceId: "article-123",
        data: {},
        items: [{ name: "bodytext", value: "<p>x</p>", accessGroups: groups }],
    });
    const result = await unlockWith({
        dcaData,
        issuerName: "sesamy",
        publisherPublicKey: signer.publicKeyPem,
        kid: "sign-1",
        openingKey: { keyId: "enc-1", algorithm: "ecdh-p256", privateKeyPem: issuer.privateKeyPem },
        grant: { accessGroups: groups },
    });
    expect(result.response.status).toBe(200);
    return Object.fromEntries(
        Object.entries(issuedKeys(result).periodKeys).map(([coordinate, key]) => [coordinate, toHex(key)]),
    );
}

describe("static period-key vectors (test-fixtures/sesamy/period-keys-v1.json)", () => {
    it("the file is the construction this publisher uses", () => {
        expect(VECTORS.format).toBe("sesamy-period-keys-v1");
        expect(VECTORS.construction).toBe("dca-construction-chain-keys");
        expect(VECTORS.chainsPerDay).toBe(1);
        expect(VECTORS.cases).toHaveLength(28);
        expect(new Set(VECTORS.cases.map((c: Case) => c.periodMinutes))).toEqual(new Set([60, 15, 5, 1440]));
        expect(VECTORS.cases.some((c: Case) => c.t.startsWith("251024T0000"))).toBe(true);
    });

    for (const periodMinutes of [60, 15, 5, 1440]) {
        it(`createDcaPublisher seals exactly these period keys (periodMinutes ${periodMinutes})`, async () => {
            const cases: Case[] = VECTORS.cases.filter((c: Case) => c.periodMinutes === periodMinutes);
            const groups = [...new Set(cases.map((c) => c.accessGroup))];
            const labels = [...new Set(cases.map((c) => c.t))];
            const expected = Object.fromEntries(cases.map((c) => [`${c.accessGroup} ${c.t}`, c.periodKey]));
            const seen: Record<string, string> = {};
            for (const t of labels) Object.assign(seen, await sealedAt(periodMinutes, t, groups));
            for (const coordinate of Object.keys(expected)) {
                expect(seen[coordinate], coordinate).toBe(expected[coordinate]);
            }
        });
    }
});
