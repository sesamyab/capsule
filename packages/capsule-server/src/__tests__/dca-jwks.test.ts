/**
 * DCA JWKS tests — issuer public keys resolved via a JWKS URL.
 *
 * These tests stub globalThis.fetch so JWKS documents can be served
 * deterministically, without network I/O.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

import {
    clearJwksCache,
    fetchJwks,
    JWKS_USER_AGENT,
    refreshJwks,
    selectActiveKeys,
    type DcaJwksCache,
    type DcaJwksCacheEntry,
    type Jwk,
    type JwksDocument,
} from "../dca-jwks";
import { generateEcdhP256KeyPair, exportP256KeyPairPem } from "../web-crypto";

interface IssuerJwkBundle {
    kid: string;
    privateKeyPem: string;
    jwk: Jwk;
}

async function makeIssuerJwkBundle(kid: string, extras?: Partial<Jwk>): Promise<IssuerJwkBundle> {
    const pair = await generateEcdhP256KeyPair();
    const { privateKeyPem } = await exportP256KeyPairPem(pair.privateKey, pair.publicKey);
    const jwk = await globalThis.crypto.subtle.exportKey("jwk", pair.publicKey);
    return {
        kid,
        privateKeyPem,
        jwk: { ...jwk, kid, use: "enc", ...extras } as Jwk,
    };
}

function stubJwksFetch(
    url: string,
    jwks: JwksDocument | (() => JwksDocument | Promise<JwksDocument>),
    init?: { cacheControl?: string; status?: number },
): void {
    globalThis.fetch = vi.fn(async (input: string | URL) => {
        const requested = typeof input === "string" ? input : input.toString();
        if (requested !== url) {
            throw new Error(`Unexpected fetch(${requested}) — test only stubs ${url}`);
        }
        const body = typeof jwks === "function" ? await jwks() : jwks;
        return new Response(JSON.stringify(body), {
            status: init?.status ?? 200,
            headers: init?.cacheControl
                ? { "Cache-Control": init.cacheControl, "Content-Type": "application/json" }
                : { "Content-Type": "application/json" },
        }) as unknown as Response;
    }) as typeof globalThis.fetch;
}

function stubJwksFetchFailure(url: string, error = "network down"): void {
    globalThis.fetch = vi.fn(async (input: string | URL) => {
        const requested = typeof input === "string" ? input : input.toString();
        if (requested !== url) {
            throw new Error(`Unexpected fetch(${requested})`);
        }
        throw new Error(error);
    }) as typeof globalThis.fetch;
}

const realFetch = globalThis.fetch;

beforeEach(() => {
    clearJwksCache();
});

afterEach(() => {
    globalThis.fetch = realFetch;
    vi.restoreAllMocks();
});

// ============================================================================
// selectActiveKeys — key filtering rules
// ============================================================================

describe("selectActiveKeys", () => {
    it("includes keys with use=enc", async () => {
        const b = await makeIssuerJwkBundle("k1", { use: "enc" });
        expect(selectActiveKeys({ keys: [b.jwk] })).toHaveLength(1);
    });

    it("includes keys with no use claim", async () => {
        const b = await makeIssuerJwkBundle("k1");
        const noUse = { ...b.jwk };
        delete noUse.use;
        expect(selectActiveKeys({ keys: [noUse] })).toHaveLength(1);
    });

    it("excludes keys with use=sig", async () => {
        const b = await makeIssuerJwkBundle("k1", { use: "sig" });
        expect(selectActiveKeys({ keys: [b.jwk] })).toHaveLength(0);
    });

    it("excludes keys flagged status=retired", async () => {
        const b = await makeIssuerJwkBundle("k1", { status: "retired" });
        expect(selectActiveKeys({ keys: [b.jwk] })).toHaveLength(0);
    });

    it("excludes keys without a kid", async () => {
        const b = await makeIssuerJwkBundle("k1");
        const noKid = { ...b.jwk };
        delete noKid.kid;
        expect(selectActiveKeys({ keys: [noKid] })).toHaveLength(0);
    });

    it("excludes unsupported key types", () => {
        const result = selectActiveKeys({
            keys: [{ kty: "OKP", crv: "Ed25519", kid: "x", x: "aaaa" } as Jwk],
        });
        expect(result).toHaveLength(0);
    });
});

// ============================================================================
// refreshJwks
// ============================================================================

describe("JWKS fetch headers", () => {
    it("sends an identifying User-Agent", async () => {
        const k1 = await makeIssuerJwkBundle("k1");
        const fetchMock = vi.fn(
            async () =>
                new Response(JSON.stringify({ keys: [k1.jwk] }), {
                    status: 200,
                    headers: { "Content-Type": "application/json" },
                }) as unknown as Response,
        );
        globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

        await refreshJwks("https://issuer.test/.well-known/dca-publishers.json");

        const init = (fetchMock.mock.calls as unknown as [string, RequestInit][])[0][1];
        expect((init.headers as Record<string, string>)["User-Agent"]).toBe(JWKS_USER_AGENT);
    });
});

describe("refreshJwks", () => {
    it("forces a re-fetch, bypassing the cache", async () => {
        const k1 = await makeIssuerJwkBundle("k1");
        const k2 = await makeIssuerJwkBundle("k2");

        const jwksUri = "https://issuer.test/.well-known/jwks.json";

        let call = 0;
        globalThis.fetch = vi.fn(async () => {
            call += 1;
            const body: JwksDocument = call === 1 ? { keys: [k1.jwk] } : { keys: [k2.jwk] };
            return new Response(JSON.stringify(body), {
                status: 200,
                headers: { "Cache-Control": "max-age=3600", "Content-Type": "application/json" },
            }) as unknown as Response;
        }) as typeof globalThis.fetch;

        const firstBody = await refreshJwks(jwksUri);
        expect(firstBody.keys[0].kid).toBe("k1");

        const secondBody = await refreshJwks(jwksUri);
        expect(secondBody.keys[0].kid).toBe("k2");
        expect(call).toBe(2);
    });
});

// ============================================================================
// Cache-Control freshness
// ============================================================================

describe("Cache-Control freshness", () => {
    function createCountingCache(): DcaJwksCache & { map: Map<string, DcaJwksCacheEntry>; gets: number; sets: number; deletes: number } {
        const map = new Map<string, DcaJwksCacheEntry>();
        const cache = {
            map,
            gets: 0,
            sets: 0,
            deletes: 0,
            get(url: string) { cache.gets += 1; return map.get(url); },
            set(url: string, entry: DcaJwksCacheEntry) { cache.sets += 1; map.set(url, entry); },
            delete(url: string) { cache.deletes += 1; map.delete(url); },
        };
        return cache;
    }

    it("honors Cache-Control max-age — fresh entries avoid network", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";

        let call = 0;
        globalThis.fetch = vi.fn(async () => {
            call += 1;
            return new Response(JSON.stringify({ keys: [k.jwk] }), {
                status: 200,
                headers: { "Cache-Control": "max-age=3600", "Content-Type": "application/json" },
            }) as unknown as Response;
        }) as typeof globalThis.fetch;

        const cache = createCountingCache();

        await fetchJwks(jwksUri, { cache });
        await fetchJwks(jwksUri, { cache });
        await fetchJwks(jwksUri, { cache });

        // Single network call — subsequent fetches hit the cache.
        expect(call).toBe(1);
        expect(cache.sets).toBe(1);
        expect(cache.gets).toBe(3);
    });

    it("defaults to 1h freshness when no Cache-Control header is present", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";

        stubJwksFetch(jwksUri, { keys: [k.jwk] }); // no cache-control

        const cache = createCountingCache();
        const before = Date.now();
        await fetchJwks(jwksUri, { cache });
        const after = Date.now();
        const entry = cache.map.get(jwksUri)!;

        // freshUntil = (clock read during the fetch) + 3600s
        expect(entry.freshUntil).toBeGreaterThanOrEqual(before + 3600_000);
        expect(entry.freshUntil).toBeLessThanOrEqual(after + 3600_000);
    });
});

// ============================================================================
// Pluggable cache backend
// ============================================================================

describe("Pluggable DcaJwksCache", () => {
    it("routes get/set through the user-supplied cache", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";
        stubJwksFetch(jwksUri, { keys: [k.jwk] }, { cacheControl: "max-age=600" });

        const map = new Map<string, DcaJwksCacheEntry>();
        const gets: string[] = [];
        const sets: string[] = [];
        const cache: DcaJwksCache = {
            get(url) { gets.push(url); return map.get(url); },
            set(url, entry) { sets.push(url); map.set(url, entry); },
        };

        await fetchJwks(jwksUri, { cache });

        expect(sets).toEqual([jwksUri]);
        const entry = map.get(jwksUri)!;
        expect(entry.jwks.keys).toHaveLength(1);
        expect(entry.freshUntil).toBeGreaterThan(Date.now());
        expect(entry.staleUntil).toBeGreaterThan(entry.freshUntil);

        // Second call should short-circuit on the cache get.
        await fetchJwks(jwksUri, { cache });
        expect(gets.length).toBeGreaterThanOrEqual(2);
    });

    it("defaults the stale window to 30 days", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";
        stubJwksFetch(jwksUri, { keys: [k.jwk] }, { cacheControl: "max-age=3600" });

        const map = new Map<string, DcaJwksCacheEntry>();
        const cache: DcaJwksCache = {
            get(url) { return map.get(url); },
            set(url, entry) { map.set(url, entry); },
        };

        await fetchJwks(jwksUri, { cache });

        const entry = map.get(jwksUri)!;
        const staleAfterFresh = entry.staleUntil - entry.freshUntil;
        const thirtyDaysMs = 30 * 24 * 3600 * 1000;
        // Allow a tiny fudge factor for measurement jitter.
        expect(staleAfterFresh).toBeGreaterThanOrEqual(thirtyDaysMs - 10);
        expect(staleAfterFresh).toBeLessThanOrEqual(thirtyDaysMs + 10);
    });

    it("serves stale cache on fetch failure within the stale window", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";

        // Pre-populate cache as if written 1 hour ago with max-age=60
        // (so freshUntil is in the past but staleUntil is far in the future).
        const now = Date.now();
        const map = new Map<string, DcaJwksCacheEntry>();
        map.set(jwksUri, {
            jwks: { keys: [k.jwk] },
            freshUntil: now - 60 * 1000,
            staleUntil: now + 30 * 24 * 3600 * 1000,
        });

        stubJwksFetchFailure(jwksUri);
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        const cache: DcaJwksCache = {
            get(url) { return map.get(url); },
            set(url, entry) { map.set(url, entry); },
        };

        const body = await fetchJwks(jwksUri, { cache });
        expect(body.keys).toHaveLength(1);
        expect(warn).toHaveBeenCalledOnce();
        expect(warn.mock.calls[0][0]).toMatch(/stale cached copy/);
    });

    it("throws when fetch fails and the cache entry is past the stale window", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";

        const now = Date.now();
        const map = new Map<string, DcaJwksCacheEntry>();
        map.set(jwksUri, {
            jwks: { keys: [k.jwk] },
            freshUntil: now - 40 * 24 * 3600 * 1000, // 40 days ago
            staleUntil: now - 10 * 24 * 3600 * 1000, // staleness expired 10 days ago
        });

        stubJwksFetchFailure(jwksUri);

        const cache: DcaJwksCache = {
            get(url) { return map.get(url); },
            set(url, entry) { map.set(url, entry); },
        };

        await expect(fetchJwks(jwksUri, { cache })).rejects.toThrow(/no cached copy is available/);
    });

    it("accepts a custom staleWindowSeconds", async () => {
        const k = await makeIssuerJwkBundle("k");
        const jwksUri = "https://issuer.test/.well-known/jwks.json";
        stubJwksFetch(jwksUri, { keys: [k.jwk] }, { cacheControl: "max-age=60" });

        const map = new Map<string, DcaJwksCacheEntry>();
        const cache: DcaJwksCache = {
            get(url) { return map.get(url); },
            set(url, entry) { map.set(url, entry); },
        };

        await fetchJwks(jwksUri, { cache, staleWindowSeconds: 120 });

        const entry = map.get(jwksUri)!;
        const staleAfterFresh = entry.staleUntil - entry.freshUntil;
        expect(staleAfterFresh).toBeGreaterThanOrEqual(120 * 1000 - 10);
        expect(staleAfterFresh).toBeLessThanOrEqual(120 * 1000 + 10);
    });
});
