/**
 * DCA v1 page reading, on the vendored DCA reference client (src/vendor/dca/).
 *
 * {@link DcaClient.processPage} hands a root here when it carries a
 * `<script class="dca-data">` carrier. Every protocol rule (request building,
 * response admission, key custody, content opening) is the reference's; this
 * module only chooses the issuer, the transport, the key retention and the
 * share-grant fallback, and maps the result to `contentName` -> string.
 */

import type { DcaErrorStage } from "./ad-lifecycle";
import {
    createBrowserClient,
    type ClientBoundKeyCapability,
    type DcaTransport,
    type OpenedContent,
    type UnlockResult,
} from "./vendor/dca/integration-client/createBrowserClient.js";
import { MarkupDeliveryReader } from "./vendor/dca/adapter-client/MarkupDeliveryReader.js";
import { PeriodKeyCache, type CacheStorage } from "./vendor/dca/adapter-client/PeriodKeyCache.js";
import { createRecipientGrantBrowserHost } from "./vendor/dca/extensions/recipient-grant/browserHost.js";
import { clientBoundKeyCapability } from "./vendor/dca/extensions/client-bound-transport/core-client/clientBoundKeyCapability.js";
import * as ecdhP256 from "./vendor/dca/extensions/client-bound-transport/core-shared--client-issuer/ecdhP256.js";
import { decodeCompactJwt } from "./vendor/dca/core-shared/compactJwt.js";

/** The v1 markup carrier; a root holding one is read as a v1 page. */
export const DCA_V1_DATA_SELECTOR = "script.dca-data";

/**
 * The `code` of the error `processPage` rejects with when items stay locked
 * and no unlock request threw; `details` holds what upstream reported.
 */
export const DCA_NOT_DELIVERED = "dca_not_delivered";

/** How long a share grant is held for one processPage call, at most. */
const GRANT_RETENTION_MS = 5 * 60 * 1000;

/**
 * Period-key retention between processPage calls:
 *   - "none": a fresh in-memory cache per call, dropped with it
 *   - "instance": one in-memory cache for the life of the DcaClient
 *   - "persistent": localStorage, shared across page loads
 */
export type DcaV1Retention = "none" | "instance" | "persistent";

export interface DcaV1Config {
    /** POSTs one unlock request and resolves to the issuer's JSON, or throws. */
    post: (url: string, body: Record<string, unknown>) => Promise<unknown>;
    /** Fetch for share-grant requests only. */
    shareFetch: typeof globalThis.fetch;
    /** Trusted unlock endpoint per issuer name. */
    unlockUrls: Record<string, string>;
    retention: DcaV1Retention;
    clientBound: boolean;
}

export interface DcaV1ProcessOptions {
    issuerName?: string;
    shareToken: string | null;
    additionalBody?: Record<string, unknown>;
}

type Opener = (contentName: string) => Promise<OpenedContent>;

export function dcaCode(err: unknown): unknown {
    return (err as { code?: unknown } | null)?.code;
}

/** The storage-key prefix of upstream PeriodKeyCache families (adapter-client/PeriodKeyCache.js STORAGE_PREFIX). */
const PERIOD_KEY_PREFIX = "dca.periodKeys.";

/** localStorage as the reference cache's storage. */
function localStorageCacheStorage(): CacheStorage | null {
    let storage: Storage;
    try {
        storage = globalThis.localStorage;
        if (!storage) return null;
    } catch {
        return null;
    }
    return {
        get: (key) => storage.getItem(key) ?? undefined,
        set(key, value) {
            try {
                storage.setItem(key, value);
            } catch {
                // best effort: a full or blocked store only costs a later unlock
            }
        },
        keys() {
            const keys: string[] = [];
            for (let i = 0; i < storage.length; i++) {
                const key = storage.key(i);
                if (key !== null) keys.push(key);
            }
            return keys;
        },
        remove: (key) => storage.removeItem(key),
    };
}

/**
 * A storage-backed period-key cache whose store reads back. Upstream refuses
 * a store holding anything unparseable under its prefix (`bad_storage`), and
 * would refuse every later unlock with it, so a bad store is cleared once and
 * read again. Null when it still fails: the caller keeps keys in memory.
 */
async function readablePersistentCache(storage: CacheStorage): Promise<PeriodKeyCache | null> {
    try {
        for (let attempt = 0; ; attempt++) {
            const cache = new PeriodKeyCache({ storage });
            try {
                await cache.entries();
                return cache;
            } catch (err) {
                if (attempt > 0 || dcaCode(err) !== "bad_storage") return null;
                for (const key of await storage.keys()) {
                    if (key.startsWith(PERIOD_KEY_PREFIX)) await storage.remove(key);
                }
            }
        }
    } catch {
        return null;
    }
}

/**
 * The issuer to ask: the first one in the page's `issuerData` that has a
 * configured unlock URL, else the first one.
 */
export function defaultIssuerName(dcaData: unknown, unlockUrls: Record<string, string>): string | undefined {
    const issuerData = (dcaData as { issuerData?: unknown } | null)?.issuerData;
    if (!Array.isArray(issuerData)) return undefined;
    const names = issuerData
        .map((entry) => (entry as { issuerName?: unknown } | null)?.issuerName)
        .filter((name): name is string => typeof name === "string");
    return names.find((name) => Object.hasOwn(unlockUrls, name)) ?? names[0];
}

/** What upstream reported for one attempt, for a "still locked" error. */
export function attemptReport(result: UnlockResult | null | undefined): Record<string, unknown> | undefined {
    if (!result) return undefined;
    if ("skipped" in result) return { skipped: result.skipped };
    const application = result.application as Record<string, unknown> | null;
    return {
        status: result.status,
        ...(result.status !== 200 ? { body: result.body } : {}),
        ...(application
            ? {
                  accepted: application.accepted,
                  notDelivered: application.notDelivered,
                  issues: application.issues,
                  errors: application.errors,
              }
            : {}),
    };
}

export class DcaV1Reader {
    private instanceCache?: PeriodKeyCache;
    private capabilityPromise?: Promise<ClientBoundKeyCapability>;

    constructor(private readonly config: DcaV1Config) {}

    /**
     * Read one v1 root: open what held keys open, unlock the rest at the
     * issuer, then present a share grant for whatever is still locked.
     *
     * Resolves with every item opened, or rejects. When the issuer request
     * threw, the rejection is that same error object.
     */
    async process(
        root: Document | Element,
        options: DcaV1ProcessOptions,
        onError: (stage: DcaErrorStage, err: unknown) => void,
    ): Promise<Record<string, string>> {
        let reader: MarkupDeliveryReader;
        try {
            reader = new MarkupDeliveryReader(root);
        } catch (err) {
            onError("parse", err);
            throw err;
        }

        const issuerName = options.issuerName ?? defaultIssuerName(reader.dcaData, this.config.unlockUrls);
        if (!issuerName) {
            const err = new Error("DCA: no issuers found in dca-data issuerData");
            onError("unlock", err);
            throw err;
        }
        const unlockUrl = Object.hasOwn(this.config.unlockUrls, issuerName)
            ? this.config.unlockUrls[issuerName]
            : undefined;

        let client: ReturnType<typeof createBrowserClient>;
        let names: string[];
        let capability: ClientBoundKeyCapability | undefined;
        try {
            capability = this.config.clientBound ? await this.capability() : undefined;
            client = createBrowserClient({
                root,
                issuerName,
                transport: this.transport(options.additionalBody),
                unlockUrl: unlockUrl ?? null,
                relayPeriodKeys: true,
                ...(await this.cacheOptions()),
                ...(capability ? { clientBoundKeyCapability: capability } : {}),
            });
            names = client.dcaData.contentNames();
        } catch (err) {
            onError("parse", err);
            throw err;
        }

        const opened = new Map<string, string>();
        const openWith = async (open: Opener, wanted: string[]): Promise<void> => {
            for (const name of wanted) {
                try {
                    opened.set(name, new TextDecoder().decode((await open(name)).bytes));
                } catch (err) {
                    // No held key opens it (none held, or only stale ones): leave it for the next source.
                    if (dcaCode(err) !== "no_key") throw err;
                }
            }
        };
        const unresolved = () => names.filter((name) => !opened.has(name));
        const local: Opener = (name) => client.openLocal(name);

        let unlockError: { error: unknown } | null = null;
        let unlockResult: UnlockResult | undefined;
        let grantResult: UnlockResult | null | undefined;
        let grantError: unknown;
        try {
            await openWith(local, names);

            if (unresolved().length > 0) {
                try {
                    unlockResult = await client.unlock(unresolved());
                } catch (err) {
                    unlockError = { error: err };
                }
                await openWith(local, unresolved());
            }

            if (unresolved().length > 0 && options.shareToken) {
                const grant = await this.presentGrant(client, root, {
                    issuerName,
                    unlockUrl,
                    shareToken: options.shareToken,
                    opened: [...opened.keys()],
                    names,
                    capability,
                });
                if ("error" in grant) {
                    grantError = grant.error;
                } else {
                    grantResult = grant.result;
                    await openWith(grant.open, unresolved());
                }
            }
        } catch (err) {
            onError("decrypt", err);
            throw err;
        }

        const missing = unresolved();
        if (missing.length > 0) {
            // The ordinary unlock threw: hand back that same error object.
            if (unlockError) {
                onError("unlock", unlockError.error);
                throw unlockError.error;
            }
            const err = Object.assign(
                new Error(`DCA: no key provided for "${missing[0]}"`, grantError === undefined ? {} : { cause: grantError }),
                {
                    code: DCA_NOT_DELIVERED,
                    details: {
                        missing,
                        unlock: attemptReport(unlockResult),
                        grant: grantError === undefined ? attemptReport(grantResult) : { error: grantError },
                    },
                },
            );
            onError("decrypt", err);
            throw err;
        }
        return Object.fromEntries(opened);
    }

    /**
     * Present the share grant for the names the ordinary unlock left locked
     * (upstream's `unlockUnresolved` contract). It goes through `shareFetch`,
     * never `unlockFn`/`fetch`, so no host credential overwrites the Bearer
     * header. The issuer and endpoint are this client's own configuration,
     * never read from the token.
     */
    private async presentGrant(
        client: ReturnType<typeof createBrowserClient>,
        root: Document | Element,
        input: {
            issuerName: string;
            unlockUrl: string | undefined;
            shareToken: string;
            opened: string[];
            names: string[];
            capability: ClientBoundKeyCapability | undefined;
        },
    ): Promise<{ open: Opener; result: UnlockResult | null } | { error: unknown }> {
        try {
            const resourceId = decodeCompactJwt(client.dcaData.resourceJWT).payload.resourceId;
            const host = createRecipientGrantBrowserHost({
                root,
                issuer: {
                    issuerName: input.issuerName,
                    unlockUrl: input.unlockUrl as string,
                    publisherOrigin: client.dcaData.publisherOrigin as string,
                    resourceId: resourceId as string,
                },
                fetch: this.config.shareFetch,
                grantReference: input.shareToken,
                retainUntil: Date.now() + GRANT_RETENTION_MS,
                ...(input.capability ? { clientBoundKeyCapability: input.capability } : {}),
            });
            const result = await host.unlockUnresolved(input.names, input.opened);
            return { open: (name) => host.openLocal(name), result };
        } catch (err) {
            return { error: err };
        }
    }

    /** Every request goes through the host's post; `additionalBody` is merged last, as under 0.10. */
    private transport(additionalBody: Record<string, unknown> | undefined): DcaTransport {
        return {
            post: async (url, request) => ({
                status: 200,
                contentType: "application/json",
                body: await this.config.post(url, { ...request, ...additionalBody }),
            }),
        };
    }

    /** `{}` lets the browser client build a fresh in-memory cache for this call. */
    private async cacheOptions(): Promise<{ cache?: PeriodKeyCache }> {
        if (this.config.retention === "none") return {};
        if (this.config.retention === "persistent") {
            const storage = localStorageCacheStorage();
            if (storage) {
                const cache = await readablePersistentCache(storage);
                return cache ? { cache } : {};
            }
        }
        this.instanceCache ??= new PeriodKeyCache();
        return { cache: this.instanceCache };
    }

    /** One ECDH P-256 key pair per DcaClient; the private half is non-extractable. */
    private capability(): Promise<ClientBoundKeyCapability> {
        this.capabilityPromise ??= (async () => {
            const pair = (await crypto.subtle.generateKey(
                { name: "ECDH", namedCurve: "P-256" },
                false,
                ["deriveKey"],
            )) as CryptoKeyPair;
            const publicKey = await crypto.subtle.exportKey("jwk", pair.publicKey);
            return clientBoundKeyCapability({ privateKey: pair.privateKey, publicKey }, ecdhP256);
        })().catch((err: unknown) => {
            this.capabilityPromise = undefined;
            throw err;
        });
        return this.capabilityPromise;
    }
}
