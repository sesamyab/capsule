/* eslint-disable @typescript-eslint/no-explicit-any -- test support reads untyped fixture JSON */
/**
 * Test support for the DCA v1 publisher: key material, the test-only
 * reference issuer, and an independent implementation of the spec's opening
 * procedures (WebCrypto only, no vendored code) to check what the publisher
 * seals.
 */

import {
    createIssuerCore,
    type AccessPolicy,
    type EndpointResult,
} from "../../../test-vendor/dca-issuer/integration-issuer/createIssuerCore.js";
import type { DcaData } from "../../dca-publisher";

const { subtle } = globalThis.crypto;
type Key = Awaited<ReturnType<typeof subtle.importKey>>;

export const utf8 = (text: string) => new TextEncoder().encode(text);
export const fromB64u = (text: string) => new Uint8Array(Buffer.from(text, "base64url"));
export const toB64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
export const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

function derOf(pem: string): Uint8Array {
    return new Uint8Array(
        Buffer.from(pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, ""), "base64"),
    );
}

function pem(kind: "PRIVATE KEY" | "PUBLIC KEY", der: ArrayBuffer): string {
    const body = Buffer.from(der).toString("base64").match(/.{1,64}/g)!.join("\n");
    return `-----BEGIN ${kind}-----\n${body}\n-----END ${kind}-----\n`;
}

export interface PemPair {
    privateKeyPem: string;
    publicKeyPem: string;
}

async function pemPair(pair: CryptoKeyPair): Promise<PemPair> {
    return {
        privateKeyPem: pem("PRIVATE KEY", await subtle.exportKey("pkcs8", pair.privateKey)),
        publicKeyPem: pem("PUBLIC KEY", await subtle.exportKey("spki", pair.publicKey)),
    };
}

type CryptoKeyPair = { privateKey: Key; publicKey: Key };

export async function ecdsaPair(): Promise<PemPair> {
    return pemPair(
        (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
            "sign",
            "verify",
        ])) as CryptoKeyPair,
    );
}

export async function ecdhPair(namedCurve = "P-256"): Promise<PemPair> {
    return pemPair(
        (await subtle.generateKey({ name: "ECDH", namedCurve }, true, ["deriveBits"])) as CryptoKeyPair,
    );
}

export async function rsaPair(modulusLength = 2048): Promise<PemPair> {
    return pemPair(
        (await subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256",
            },
            true,
            ["encrypt", "decrypt"],
        )) as CryptoKeyPair,
    );
}

export function ecdsaPublicKey(publicKeyPem: string): Promise<Key> {
    return subtle.importKey("spki", derOf(publicKeyPem), { name: "ECDSA", namedCurve: "P-256" }, false, [
        "verify",
    ]);
}

export function openingPrivateKey(algorithm: "ecdh-p256" | "rsa-oaep", privateKeyPem: string): Promise<Key> {
    return algorithm === "ecdh-p256"
        ? subtle.importKey("pkcs8", derOf(privateKeyPem), { name: "ECDH", namedCurve: "P-256" }, false, [
              "deriveBits",
          ])
        : subtle.importKey("pkcs8", derOf(privateKeyPem), { name: "RSA-OAEP", hash: "SHA-256" }, false, [
              "decrypt",
          ]);
}

export function decodeJwt(token: string): { header: any; payload: any; signingInput: string; signature: Uint8Array } {
    const [h, p, s] = token.split(".");
    return {
        header: JSON.parse(Buffer.from(h, "base64url").toString("utf8")),
        payload: JSON.parse(Buffer.from(p, "base64url").toString("utf8")),
        signingInput: `${h}.${p}`,
        signature: fromB64u(s),
    };
}

// ---------------------------------------------------------------------------
// Independent spec procedures (docs/spec--content-protection.md,
// docs/spec--sealed-key-envelopes.md). WebCrypto only.
// ---------------------------------------------------------------------------

/** U32BE(length) || bytes */
export function lpb(bytes: Uint8Array): Uint8Array {
    const out = new Uint8Array(4 + bytes.length);
    new DataView(out.buffer).setUint32(0, bytes.length);
    out.set(bytes, 4);
    return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}

/** Content AAD, content-protection 3.2: LP(renderId) || LP(contentName). */
export function contentAad(renderId: string, contentName: string): Uint8Array {
    return concat(lpb(utf8(renderId)), lpb(utf8(contentName)));
}

/** Wrap nonce, content-protection 4.1. */
export async function wrapNonce(
    renderId: string,
    contentName: string,
    accessGroup: string,
    t: string,
    wrapAad = new Uint8Array(0),
): Promise<Uint8Array> {
    const context = concat(
        utf8("dca-derivation-content-key-wrap-nonce"),
        new Uint8Array([0]),
        fromB64u(renderId),
        lpb(utf8(contentName)),
        lpb(utf8(accessGroup)),
        lpb(utf8(t)),
        lpb(wrapAad),
    );
    return new Uint8Array(await subtle.digest("SHA-256", context)).subarray(0, 12);
}

export async function aesGcm(
    mode: "encrypt" | "decrypt",
    key: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    aad?: Uint8Array,
): Promise<Uint8Array> {
    const handle = await subtle.importKey("raw", key, { name: "AES-GCM" }, false, [mode]);
    const params = aad === undefined ? { name: "AES-GCM", iv: nonce } : { name: "AES-GCM", iv: nonce, additionalData: aad };
    return new Uint8Array(await subtle[mode](params, handle, data));
}

/** Open one sealed item: AES-128-GCM, zero nonce, content AAD. */
export async function openContent(
    contentKey: Uint8Array,
    renderId: string,
    contentName: string,
    sealed: string,
): Promise<string> {
    expectLength(contentKey, 16, "contentKey");
    const plain = await aesGcm("decrypt", contentKey, new Uint8Array(12), fromB64u(sealed), contentAad(renderId, contentName));
    return new TextDecoder().decode(plain);
}

/** Unwrap a period-key wrap entry to the content key: derived nonce, no AAD. */
export async function unwrapContentKey(
    periodKey: Uint8Array,
    renderId: string,
    contentName: string,
    accessGroup: string,
    t: string,
    wrapped: string,
): Promise<Uint8Array> {
    expectLength(periodKey, 16, "periodKey");
    const nonce = await wrapNonce(renderId, contentName, accessGroup, t);
    return aesGcm("decrypt", periodKey, nonce, fromB64u(wrapped));
}

/** ECDH P-256 envelope, sealed-key-envelopes section 4. */
export async function openEcdhEnvelope(envelope: string, bind: string, privateKeyPem: string): Promise<Uint8Array> {
    const bytes = fromB64u(envelope);
    expectLength(bytes, 97, "ECDH envelope");
    const privateKey = await openingPrivateKey("ecdh-p256", privateKeyPem);
    const point = await subtle.importKey("raw", bytes.subarray(0, 65), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: point }, privateKey, 256));
    return aesGcm("decrypt", shared, new Uint8Array(12), bytes.subarray(65), utf8(bind));
}

/** RSA-OAEP envelope, sealed-key-envelopes section 5: plaintext is BIND || key. */
export async function openRsaEnvelope(envelope: string, bind: string, privateKeyPem: string): Promise<Uint8Array> {
    const privateKey = await openingPrivateKey("rsa-oaep", privateKeyPem);
    const plain = new Uint8Array(await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, fromB64u(envelope)));
    const expected = utf8(bind);
    if (toHex(plain.subarray(0, expected.length)) !== toHex(expected)) {
        throw new Error(`RSA envelope does not carry BIND ${bind}`);
    }
    return plain.subarray(expected.length);
}

export function bindOf(renderId: string, at: { contentName?: string; accessGroup?: string; t?: string }): string {
    return at.contentName !== undefined
        ? `dca-bind-key-envelope|c|${renderId}|${at.contentName}`
        : `dca-bind-key-envelope|p|${renderId}|${at.accessGroup}|${at.t}`;
}

function expectLength(bytes: Uint8Array, length: number, what: string): void {
    if (bytes.length !== length) throw new Error(`${what} is ${bytes.length} bytes, expected ${length}`);
}

// ---------------------------------------------------------------------------
// The test-only base issuer (test-vendor/dca-issuer), no extensions.
// ---------------------------------------------------------------------------

export interface OpeningKey {
    keyId: string;
    algorithm: "ecdh-p256" | "rsa-oaep";
    privateKeyPem: string;
}

export interface Grant {
    contentNames?: string[];
    accessGroups?: string[];
}

/** The unlock request a client sends to one issuer, built from the page's dcaData. */
export function unlockRequest(dcaData: DcaData, issuerName: string): string {
    const block = dcaData.issuerData.find((entry) => entry.issuerName === issuerName);
    if (!block) throw new Error(`no issuer block for ${issuerName}`);
    return JSON.stringify({
        version: dcaData.version,
        issuerName,
        resourceJWT: dcaData.resourceJWT,
        keyId: block.keyId,
        sealed: block.sealed,
    });
}

/**
 * Ask the reference issuer, registered with the publisher's public key under
 * `kid`, to open the request with `openingKey`. The policy grants the
 * requested content names and every requested period of the granted groups.
 */
export async function unlockWith(input: {
    dcaData: DcaData;
    issuerName: string;
    /** SPKI PEM, or an imported ECDSA P-256 verify key. */
    publisherPublicKey: string | Key;
    kid: string;
    openingKey: OpeningKey;
    grant: Grant;
    /** The issuer's admission caps; the reference defaults when omitted. */
    issuerLimits?: { maxEntries?: number; maxEntriesPerGroup?: number; maxBodyBytes?: number };
}): Promise<EndpointResult & { asked: unknown[] }> {
    const asked: unknown[] = [];
    const accessPolicy: AccessPolicy = {
        decide(claims, requested) {
            asked.push({ resource: claims.resource, requested });
            return {
                contentNames: requested.contentNames.filter((name) =>
                    (input.grant.contentNames ?? []).includes(name),
                ),
                periodGrants: (input.grant.accessGroups ?? []).map((accessGroup) => ({
                    accessGroup,
                    periods: requested.periodCoordinates[accessGroup] ?? [],
                })),
            };
        },
    };
    const { endpoint } = createIssuerCore({
        operatingIssuerNames: [input.issuerName],
        accessPolicy,
        periodKeyInput: true,
        ...(input.issuerLimits ? { limits: input.issuerLimits } : {}),
    });
    const privateKey = await openingPrivateKey(input.openingKey.algorithm, input.openingKey.privateKeyPem);
    const result = await endpoint.handleDocument(unlockRequest(input.dcaData, input.issuerName), {
        kid: input.kid,
        publicKey:
            typeof input.publisherPublicKey === "string"
                ? await ecdsaPublicKey(input.publisherPublicKey)
                : input.publisherPublicKey,
        openingKeys: {
            get(issuerName, keyId) {
                if (issuerName !== input.issuerName || keyId !== input.openingKey.keyId) return undefined;
                return { algorithm: input.openingKey.algorithm, privateKey };
            },
        },
    });
    return { ...result, asked };
}

export interface IssuedKeys {
    contentKeys: Record<string, Uint8Array>;
    /** By `${accessGroup} ${t}`. */
    periodKeys: Record<string, Uint8Array>;
}

export function issuedKeys(result: EndpointResult): IssuedKeys {
    const keys = (result.response.body as any).keys ?? {};
    const contentKeys: Record<string, Uint8Array> = {};
    for (const { contentName, key } of keys.contentKeys ?? []) contentKeys[contentName] = fromB64u(key);
    const periodKeys: Record<string, Uint8Array> = {};
    for (const { accessGroup, period, key } of keys.periodKeys ?? []) periodKeys[`${accessGroup} ${period}`] = fromB64u(key);
    return { contentKeys, periodKeys };
}

// ---------------------------------------------------------------------------
// Independent canonical chain-key construction (spec-profile--chain-keys.md
// section 6), used to check the publisher's period keys byte for byte.
// ---------------------------------------------------------------------------

const CONSTRUCTION_ID = utf8("dca-construction-chain-keys");

function u16(value: number): Uint8Array {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, value);
    return out;
}

function u32(value: number): Uint8Array {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, value);
    return out;
}

/** ROOT_INFO (0x01), STEP_INFO (0x02) or LEAF_INFO (0x03), section 6.4. */
export function chainInfo(
    domain: 1 | 2 | 3,
    accessGroup: string,
    chainsPerDay: number,
    periodMinutes: number,
    windowStart: number,
    position: number,
): Uint8Array {
    const group = utf8(accessGroup);
    return concat(
        new Uint8Array([domain]),
        u16(CONSTRUCTION_ID.length),
        CONSTRUCTION_ID,
        u16(group.length),
        group,
        u16(chainsPerDay),
        u16(periodMinutes),
        u32(windowStart),
        u16(position),
    );
}

/** HKDF-SHA-256, empty salt, 16 octets (section 6.3). */
export async function hkdf16(ikm: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
    const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(
        await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info }, key, 128),
    );
}

/** Minutes since 1970-01-01T00:00Z of a YYMMDDTHHMM label. */
export function labelMinutes(t: string): number {
    const [, yy, mo, dd, hh, mi] = /^(\d\d)(\d\d)(\d\d)T(\d\d)(\d\d)$/.exec(t)!.map(Number);
    return Date.UTC(2000 + yy, mo - 1, dd, hh, mi) / 60000;
}

/** periodKey[t] = Leaf(Step*(Root(secret)), position(t)), section 6.1. */
export async function canonicalPeriodKey(
    secret: Uint8Array,
    accessGroup: string,
    geometry: { chainsPerDay: number; periodMinutes: number },
    t: string,
): Promise<Uint8Array> {
    const { chainsPerDay, periodMinutes } = geometry;
    const windowMinutes = 1440 / chainsPerDay;
    const positions = windowMinutes / periodMinutes;
    const minutes = labelMinutes(t);
    const windowStart = Math.floor(minutes / windowMinutes) * windowMinutes;
    const position = (minutes - windowStart) / periodMinutes;
    const info = (domain: 1 | 2 | 3, at: number) =>
        chainInfo(domain, accessGroup, chainsPerDay, periodMinutes, windowStart, at);
    let chainKey = await hkdf16(secret, info(1, positions - 1));
    for (let at = positions - 2; at >= position; at--) chainKey = await hkdf16(chainKey, info(2, at));
    return hkdf16(chainKey, info(3, position));
}

// ---------------------------------------------------------------------------
// Upstream fixture files (repository root test-fixtures/dca-v1), with the bridge's tagged
// values decoded: Uint8Array, Date and Record.
// ---------------------------------------------------------------------------

export function decodeTagged(value: unknown): any {
    if (Array.isArray(value)) return value.map(decodeTagged);
    if (value === null || typeof value !== "object") return value;
    const record = value as Record<string, any>;
    if (record.$type === "Uint8Array") return fromB64u(record.base64url);
    if (record.$type === "Date") return new Date(record.iso);
    if (record.$type === "Record") return decodeTaggedMembers(record.value);
    return decodeTaggedMembers(record);
}

function decodeTaggedMembers(record: Record<string, unknown>): Record<string, any> {
    return Object.fromEntries(Object.entries(record).map(([name, member]) => [name, decodeTagged(member)]));
}
