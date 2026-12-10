/**
 * Web Crypto key handling and encoding helpers.
 *
 * Works with:
 * - Node.js 20+
 * - Cloudflare Workers
 * - Deno
 * - Modern browsers
 */

// Type aliases for Web Crypto API (for cross-platform DTS compatibility)
type WebCrypto = typeof globalThis.crypto;
type WebSubtleCrypto = WebCrypto["subtle"];
export type WebCryptoKey = Awaited<ReturnType<WebSubtleCrypto["importKey"]>>;
// Simplified JWK type for EC and RSA public keys
type WebJsonWebKey = {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
    d?: string;
    [key: string]: unknown;
};

/** Get the global crypto object (Node.js 20+, Cloudflare Workers, browsers) */
function getCrypto(): WebCrypto {
    if (typeof globalThis.crypto === "undefined") {
        throw new Error("Web Crypto API not available. Use Node.js 20+ or a modern runtime.");
    }
    return globalThis.crypto;
}

/**
 * Convert Uint8Array to base64.
 */
export function toBase64(bytes: Uint8Array): string {
  // Works in both Node.js and browsers
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  // Chunk to avoid exceeding max call stack size with spread operator
  const CHUNK_SIZE = 0x8000; // 32KB chunks
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK_SIZE));
  }
  return btoa(binary);
}

/**
 * Convert base64 to Uint8Array.
 */
export function fromBase64(base64: string): Uint8Array {
    if (typeof Buffer !== "undefined") {
        return new Uint8Array(Buffer.from(base64, "base64"));
    }
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

/**
 * Convert Uint8Array to base64url.
 */
export function toBase64Url(bytes: Uint8Array): string {
    return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/**
 * Convert base64url to Uint8Array.
 */
export function fromBase64Url(base64url: string): Uint8Array {
    // Pad with = to make it valid base64
    const padded = base64url.replace(/-/g, "+").replace(/_/g, "/");
    const padding = (4 - (padded.length % 4)) % 4;
    const base64 = padded + "=".repeat(padding);
    return fromBase64(base64);
}

// ============================================================================
// RSA-OAEP Operations
// ============================================================================

/**
 * Import an RSA public key from SPKI format (DER bytes or PEM string).
 */
export async function importRsaPublicKey(
    key: Uint8Array | string,
): Promise<WebCryptoKey> {
    const crypto = getCrypto();

    let keyData: Uint8Array;
    if (typeof key === "string") {
        // Parse PEM format
        const pemHeader = "-----BEGIN PUBLIC KEY-----";
        const pemFooter = "-----END PUBLIC KEY-----";

        if (key.includes(pemHeader)) {
            const pemContent = key
                .replace(pemHeader, "")
                .replace(pemFooter, "")
                .replace(/\s/g, "");
            keyData = fromBase64(pemContent);
        } else {
            // Assume base64-encoded SPKI
            keyData = fromBase64(key);
        }
    } else {
        keyData = key;
    }

    return crypto.subtle.importKey(
        "spki",
        keyData,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"],
    );
}

// ============================================================================
// PEM
// ============================================================================

/**
 * Convert PKCS8 private key to PEM format.
 */
export function privateKeyToPem(pkcs8: Uint8Array): string {
    const base64 = toBase64(pkcs8);
    const lines: string[] = [];
    for (let i = 0; i < base64.length; i += 64) {
        lines.push(base64.slice(i, i + 64));
    }
    return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----`;
}

/**
 * Convert SPKI public key to PEM format.
 */
export function publicKeyToPem(spki: Uint8Array): string {
    const base64 = toBase64(spki);
    const lines: string[] = [];
    for (let i = 0; i < base64.length; i += 64) {
        lines.push(base64.slice(i, i + 64));
    }
    return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

/**
 * Parse a PEM-encoded key into raw DER bytes.
 */
export function parsePem(pem: string): Uint8Array {
    const pemHeader = /-----BEGIN [A-Z ]+-----/;
    const pemFooter = /-----END [A-Z ]+-----/;
    const b64 = pem.replace(pemHeader, "").replace(pemFooter, "").replace(/\s/g, "");
    return fromBase64(b64);
}

// ============================================================================
// ECDH P-256 Operations (for DCA issuer key sealing)
// ============================================================================

/**
 * Generate an ECDH P-256 key pair.
 * Returns extractable keys so the public key can be exported.
 */
export async function generateEcdhP256KeyPair(): Promise<{
    privateKey: WebCryptoKey;
    publicKey: WebCryptoKey;
}> {
    const crypto = getCrypto();
    const keyPair = (await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true,
        ["deriveBits"],
    )) as { privateKey: WebCryptoKey; publicKey: WebCryptoKey };
    return keyPair;
}

/**
 * Import an ECDH P-256 public key from SPKI PEM or DER.
 */
export async function importEcdhP256PublicKey(key: Uint8Array | string): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    const keyData = typeof key === "string" ? parsePem(key) : key;
    return crypto.subtle.importKey(
        "spki",
        keyData,
        { name: "ECDH", namedCurve: "P-256" },
        true,
        [],
    );
}

/**
 * Import an ECDH P-256 public key from a JWK (RFC 7517).
 */
export async function importEcdhP256PublicKeyFromJwk(jwk: WebJsonWebKey): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (crypto.subtle.importKey as any)(
        "jwk",
        jwk,
        { name: "ECDH", namedCurve: "P-256" },
        true,
        [],
    );
}

/**
 * Import an RSA-OAEP public key from a JWK (RFC 7517).
 */
export async function importRsaPublicKeyFromJwk(jwk: WebJsonWebKey): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (crypto.subtle.importKey as any)(
        "jwk",
        jwk,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"],
    );
}

/**
 * Import an ECDH P-256 private key from PKCS8 PEM or DER.
 */
export async function importEcdhP256PrivateKey(key: Uint8Array | string): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    const keyData = typeof key === "string" ? parsePem(key) : key;
    return crypto.subtle.importKey(
        "pkcs8",
        keyData,
        { name: "ECDH", namedCurve: "P-256" },
        false,
        ["deriveBits"],
    );
}

// ============================================================================
// ECDSA P-256 Operations (ES256 for DCA JWTs)
// ============================================================================

/**
 * Generate an ECDSA P-256 key pair for ES256 signing.
 */
export async function generateEcdsaP256KeyPair(): Promise<{
    privateKey: WebCryptoKey;
    publicKey: WebCryptoKey;
}> {
    const crypto = getCrypto();
    const keyPair = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
    )) as { privateKey: WebCryptoKey; publicKey: WebCryptoKey };
    return keyPair;
}

/**
 * Import an ECDSA P-256 private key from PKCS8 PEM or DER.
 */
export async function importEcdsaP256PrivateKey(key: Uint8Array | string): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    const keyData = typeof key === "string" ? parsePem(key) : key;
    return crypto.subtle.importKey(
        "pkcs8",
        keyData,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
    );
}

/**
 * Import an ECDSA P-256 public key from SPKI PEM or DER.
 */
export async function importEcdsaP256PublicKey(key: Uint8Array | string): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    const keyData = typeof key === "string" ? parsePem(key) : key;
    return crypto.subtle.importKey(
        "spki",
        keyData,
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"],
    );
}

/**
 * Import an ECDSA P-256 public key from a JWK (RFC 7517).
 */
export async function importEcdsaP256PublicKeyFromJwk(jwk: WebJsonWebKey): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (crypto.subtle.importKey as any)(
        "jwk",
        jwk,
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"],
    );
}

/**
 * Export an ECDSA P-256 public key as a JWK (RFC 7517).
 */
export async function exportEcdsaP256PublicKeyAsJwk(
    publicKey: WebCryptoKey,
): Promise<WebJsonWebKey> {
    const crypto = getCrypto();
    return crypto.subtle.exportKey("jwk", publicKey) as Promise<WebJsonWebKey>;
}

/**
 * Export an ECDSA/ECDH P-256 key pair to PEM format.
 */
export async function exportP256KeyPairPem(
    privateKey: WebCryptoKey,
    publicKey: WebCryptoKey,
): Promise<{ privateKeyPem: string; publicKeyPem: string }> {
    const crypto = getCrypto();
    const privDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
    const pubDer = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
    return {
        privateKeyPem: privateKeyToPem(privDer),
        publicKeyPem: publicKeyToPem(pubDer),
    };
}

/**
 * Import an RSA-OAEP private key from PKCS8 PEM or DER.
 */
export async function importRsaPrivateKey(
    key: Uint8Array | string,
): Promise<WebCryptoKey> {
    const crypto = getCrypto();
    const keyData = typeof key === "string" ? parsePem(key) : key;
    return crypto.subtle.importKey(
        "pkcs8",
        keyData,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"],
    );
}

