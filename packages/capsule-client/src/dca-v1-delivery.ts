/**
 * DCA v1 unlocking without a DOM, for servers and edge workers: the same
 * vendored reference client as {@link DcaV1Reader}, reading the data directly
 * instead of from a page.
 */

import { attemptReport, dcaCode, DCA_NOT_DELIVERED, defaultIssuerName } from "./dca-v1";
import { decodeCompactJwt } from "./vendor/dca/core-shared/compactJwt.js";
import { createDeliveryClient } from "./vendor/dca/integration-client/createDeliveryClient.js";

/** The `code` of the error when the content is signed for another site. */
export const DCA_ORIGIN_MISMATCH = "dca_origin_mismatch";

/** The `code` of the error when an item is not UTF-8 text, such as an image. */
export const DCA_NOT_TEXT = "dca_not_text";

export interface DcaDelivery {
    /** The `dcaData` from `publisher.render()`, or the parsed `script.dca-data`. */
    dcaData: object;
    /** base64url ciphertext per contentName, as `publisher.render()` returns it. */
    sealedContent: Record<string, string>;
}

export interface UnlockDcaDeliveryOptions {
    /**
     * The site the content was served from, e.g. "https://www.acme-news.example".
     * Take it from your own configuration, not from `dcaData`: content signed
     * for another origin is refused.
     */
    publisherOrigin: string;
    /** Trusted https unlock endpoint per issuer name. */
    unlockUrls: Record<string, string>;
    /** The issuer to ask. Default: the first one in the data that has an unlock URL. */
    issuerName?: string;
    /**
     * Sends the unlock request with the reader's credentials and resolves to
     * the issuer's JSON. Throw when the issuer refuses.
     */
    unlockFn: (unlockUrl: string, request: object) => Promise<unknown>;
}

/**
 * Unlock a DCA v1 delivery and return the readable content per contentName.
 *
 * Keeps no keys between calls, so a server can't open one reader's content
 * with another reader's keys. The result is readable content for this reader:
 * never store it in a shared cache.
 *
 * Resolves with every item opened, or rejects: with the same error `unlockFn`
 * threw, or with an error whose `code` is "dca_not_delivered" when the issuer
 * answered without keys for every item. Only text can be returned: an item that
 * is not valid UTF-8 rejects with `code` "dca_not_text".
 */
export async function unlockDcaDelivery(
    { dcaData, sealedContent }: DcaDelivery,
    options: UnlockDcaDeliveryOptions,
): Promise<Record<string, string>> {
    const { publisherOrigin, unlockUrls, unlockFn } = options;
    const issuerName = options.issuerName ?? defaultIssuerName(dcaData, unlockUrls);
    if (!issuerName) throw new Error("DCA: no issuers found in dcaData.issuerData");

    const client = createDeliveryClient({
        reader: {
            dcaData,
            publisherOrigin,
            extract: (name) => (Object.hasOwn(sealedContent, name) ? sealedContent[name]! : null),
        },
        issuerName,
        unlockUrl: Object.hasOwn(unlockUrls, issuerName) ? unlockUrls[issuerName] : null,
        relayPeriodKeys: true,
        transport: {
            post: async (url, request) => ({
                status: 200,
                contentType: "application/json",
                body: await unlockFn(url, request),
            }),
        },
    });

    // In a browser the issuer compares the signed origin with the request's
    // Origin header. A server sends none, so compare it here.
    const signedOrigin = decodeCompactJwt(client.dcaData.resourceJWT).payload.origin;
    if (signedOrigin !== client.dcaData.publisherOrigin) {
        throw Object.assign(
            new Error(`DCA: the content is signed for "${signedOrigin}", not "${publisherOrigin}"`),
            { code: DCA_ORIGIN_MISMATCH },
        );
    }

    const names = client.dcaData.contentNames();
    const result = await client.unlock(names);

    const content: Record<string, string> = {};
    const missing: string[] = [];
    for (const name of names) {
        let opened;
        try {
            opened = await client.openLocal(name);
        } catch (err) {
            if (dcaCode(err) !== "no_key") throw err;
            missing.push(name);
            continue;
        }
        content[name] = decodeText(name, opened);
    }
    if (missing.length > 0) {
        throw Object.assign(new Error(`DCA: no key provided for "${missing[0]}"`), {
            code: DCA_NOT_DELIVERED,
            details: { missing, unlock: attemptReport(result) },
        });
    }
    return content;
}

/** Decode strictly: the default decoder would silently replace binary bytes. */
function decodeText(
    name: string,
    { bytes, contentType }: { bytes: Uint8Array; contentType: string },
): string {
    try {
        return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
        throw Object.assign(new Error(`DCA: "${name}" (${contentType}) is not UTF-8 text`), {
            code: DCA_NOT_TEXT,
            details: { contentName: name, contentType },
        });
    }
}
