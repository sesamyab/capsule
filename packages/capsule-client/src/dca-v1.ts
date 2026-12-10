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
} from "./vendor/dca/integration-client/createBrowserClient.js";
import { MarkupDeliveryReader } from "./vendor/dca/adapter-client/MarkupDeliveryReader.js";
import { PeriodKeyCache, type CacheStorage } from "./vendor/dca/adapter-client/PeriodKeyCache.js";
import { createRecipientGrantBrowserHost } from "./vendor/dca/extensions/recipient-grant/browserHost.js";
import { clientBoundKeyCapability } from "./vendor/dca/extensions/client-bound-transport/core-client/clientBoundKeyCapability.js";
import * as ecdhP256 from "./vendor/dca/extensions/client-bound-transport/core-shared--client-issuer/ecdhP256.js";
import { decodeCompactJwt } from "./vendor/dca/core-shared/compactJwt.js";

/** The v1 markup carrier; a root holding one is read as a v1 page. */
export const DCA_V1_DATA_SELECTOR = "script.dca-data";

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

function dcaCode(err: unknown): unknown {
    return (err as { code?: unknown } | null)?.code;
}

/** localStorage as the reference cache's storage; every failure is a miss, never an unlock failure. */
function localStorageCacheStorage(): CacheStorage | null {
    let storage: Storage;
    try {
        storage = globalThis.localStorage;
        if (!storage) return null;
    } catch {
        return null;
    }
    return {
        get(key) {
            try {
                return storage.getItem(key) ?? undefined;
            } catch {
                return undefined;
            }
        },
        set(key, value) {
            try {
                storage.setItem(key, value);
            } catch {
                // best effort: a full or blocked store only costs a later unlock
            }
        },
        keys() {
            try {
                const keys: string[] = [];
                for (let i = 0; i < storage.length; i++) {
                    const key = storage.key(i);
                    if (key !== null) keys.push(key);
                }
                return keys;
            } catch {
                return [];
            }
        },
        remove(key) {
            try {
                storage.removeItem(key);
            } catch {
                // best effort
            }
        },
    };
}

function firstIssuerName(dcaData: unknown): string | undefined {
    const issuerData = (dcaData as { issuerData?: unknown } | null)?.issuerData;
    if (!Array.isArray(issuerData)) return undefined;
    const name = (issuerData[0] as { issuerName?: unknown } | undefined)?.issuerName;
    return typeof name === "string" ? name : undefined;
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

        const issuerName = options.issuerName ?? firstIssuerName(reader.dcaData);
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
                ...this.cacheOptions(),
                ...(capability ? { clientBoundKeyCapability: capability } : {}),
            });
            names = client.dcaData.contentNames();
        } catch (err) {
            onError("parse", err);
            throw err;
        }

        const opened = new Map<string, string>();
        const lastMiss = new Map<string, unknown>();
        const openWith = async (open: Opener, wanted: string[]): Promise<void> => {
            for (const name of wanted) {
                try {
                    opened.set(name, new TextDecoder().decode((await open(name)).bytes));
                    lastMiss.delete(name);
                } catch (err) {
                    // "no key held" and "held key does not open it" leave the item for the next source.
                    const code = dcaCode(err);
                    if (code !== "no_key" && code !== "decrypt_failed") throw err;
                    lastMiss.set(name, err);
                }
            }
        };
        const unresolved = () => names.filter((name) => !opened.has(name));
        const local: Opener = (name) => client.openLocal(name);

        let unlockError: { error: unknown } | null = null;
        try {
            await openWith(local, names);

            if (unresolved().length > 0) {
                try {
                    await client.unlock(unresolved());
                } catch (err) {
                    unlockError = { error: err };
                }
                if (!unlockError) await openWith(local, unresolved());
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
                    unlockError ??= { error: grant.error };
                } else {
                    await openWith(grant.open, unresolved());
                }
            }
        } catch (err) {
            onError("decrypt", err);
            throw err;
        }

        const missing = unresolved();
        if (missing.length > 0) {
            if (unlockError) {
                onError("unlock", unlockError.error);
                throw unlockError.error;
            }
            const err =
                lastMiss.get(missing[0]!) ?? new Error(`DCA: no key provided for "${missing[0]}"`);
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
    ): Promise<{ open: Opener } | { error: unknown }> {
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
            await host.unlockUnresolved(input.names, input.opened);
            return { open: (name) => host.openLocal(name) };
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

    private cacheOptions(): { cache?: PeriodKeyCache; storage?: CacheStorage } {
        if (this.config.retention === "none") return {};
        if (this.config.retention === "persistent") {
            const storage = localStorageCacheStorage();
            if (storage) return { storage };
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
