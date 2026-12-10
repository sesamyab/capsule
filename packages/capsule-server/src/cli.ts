#!/usr/bin/env node

import {
    generateEcdsaP256KeyPair,
    generateEcdhP256KeyPair,
    exportP256KeyPairPem,
    toBase64Url,
} from "./index";

type Format = "text" | "json";

interface ParsedArgs {
    subcommand: string | null;
    format: Format;
    help: boolean;
}

const USAGE = `Usage: capsule-server <command> [--json]

Commands:
  generate-publisher-keys   ES256 (ECDSA P-256) signing keypair (PEM) and a signing kid
  generate-issuer-keys      ECDH P-256 issuer keypair (PEM) and a keyId
  generate-period-secret    periodKeySecret: 32 random bytes, base64url
  generate-all              Publisher keys, kid and period secret, formatted for .env

Flags:
  --json    Emit machine-readable JSON instead of human-readable text
  --help    Show this help

Examples:
  npx @sesamy/capsule-server generate-all >> .env.local
  npx @sesamy/capsule-server generate-issuer-keys --json | jq -r .privateKeyPem > issuer.pem
`;

function parseArgs(argv: string[]): ParsedArgs {
    let subcommand: string | null = null;
    let format: Format = "text";
    let help = false;
    for (const arg of argv) {
        if (arg === "--json") format = "json";
        else if (arg === "--help" || arg === "-h") help = true;
        else if (!subcommand) subcommand = arg;
    }
    return { subcommand, format, help };
}

/**
 * A key id naming the day the key was made, plus a random suffix so two keys
 * made the same day (e.g. a same-day rotation) never share an id,
 * e.g. "sign-2026-12-10-3fa9c21b".
 */
function keyId(prefix: string): string {
    const suffix = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(4)), (b) =>
        b.toString(16).padStart(2, "0"),
    ).join("");
    return `${prefix}-${new Date().toISOString().slice(0, 10)}-${suffix}`;
}

function periodKeySecret(): string {
    return toBase64Url(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function isTTY(): boolean {
    return Boolean(process.stdout.isTTY);
}

function writeComment(text: string): void {
    if (isTTY()) process.stdout.write(`# ${text}\n`);
}

async function cmdPublisherKeys(format: Format): Promise<void> {
    const pair = await generateEcdsaP256KeyPair();
    const { privateKeyPem, publicKeyPem } = await exportP256KeyPairPem(
        pair.privateKey,
        pair.publicKey,
    );
    const signingKid = keyId("sign");
    if (format === "json") {
        process.stdout.write(JSON.stringify({ privateKeyPem, publicKeyPem, signingKid }) + "\n");
        return;
    }
    writeComment("Publisher ES256 private key: signingKeyPem (keep secret)");
    process.stdout.write(privateKeyPem + "\n");
    writeComment("Publisher ES256 public key (register with each issuer under the kid)");
    process.stdout.write(publicKeyPem + "\n");
    writeComment("signingKid");
    process.stdout.write(signingKid + "\n");
}

async function cmdIssuerKeys(format: Format): Promise<void> {
    const pair = await generateEcdhP256KeyPair();
    const { privateKeyPem, publicKeyPem } = await exportP256KeyPairPem(
        pair.privateKey,
        pair.publicKey,
    );
    const issuerKeyId = keyId("enc");
    if (format === "json") {
        process.stdout.write(
            JSON.stringify({ privateKeyPem, publicKeyPem, keyId: issuerKeyId }) + "\n",
        );
        return;
    }
    writeComment("Issuer ECDH P-256 private key (keep secret, issuer only)");
    process.stdout.write(privateKeyPem + "\n");
    writeComment("Issuer ECDH P-256 public key: the publisher's issuers[].publicKeyPem");
    process.stdout.write(publicKeyPem + "\n");
    writeComment("keyId: the publisher's issuers[].keyId");
    process.stdout.write(issuerKeyId + "\n");
}

async function cmdPeriodSecret(format: Format): Promise<void> {
    const secret = periodKeySecret();
    if (format === "json") {
        process.stdout.write(JSON.stringify({ periodKeySecret: secret }) + "\n");
        return;
    }
    writeComment("periodKeySecret (32 random bytes, base64url; publisher only, same on every node)");
    process.stdout.write(secret + "\n");
}

async function cmdAll(format: Format): Promise<void> {
    const pair = await generateEcdsaP256KeyPair();
    const { privateKeyPem, publicKeyPem } = await exportP256KeyPairPem(
        pair.privateKey,
        pair.publicKey,
    );
    const signingKid = keyId("sign");
    const secret = periodKeySecret();

    if (format === "json") {
        process.stdout.write(
            JSON.stringify({
                publisherSigningKeyPem: privateKeyPem,
                publisherPublicKeyPem: publicKeyPem,
                signingKid,
                periodKeySecret: secret,
            }) + "\n",
        );
        return;
    }
    writeComment("Paste into .env / .env.local");
    process.stdout.write(`PUBLISHER_SIGNING_KEY="${privateKeyPem}"\n`);
    process.stdout.write(`PUBLISHER_PUBLIC_KEY="${publicKeyPem}"\n`);
    process.stdout.write(`PUBLISHER_SIGNING_KID="${signingKid}"\n`);
    process.stdout.write(`PERIOD_KEY_SECRET="${secret}"\n`);
}

async function main(): Promise<void> {
    const args = parseArgs(process.argv.slice(2));

    if (args.help) {
        process.stdout.write(USAGE);
        return;
    }
    if (!args.subcommand) {
        process.stderr.write(USAGE);
        process.exit(1);
    }

    switch (args.subcommand) {
        case "generate-publisher-keys":
            await cmdPublisherKeys(args.format);
            return;
        case "generate-issuer-keys":
            await cmdIssuerKeys(args.format);
            return;
        case "generate-period-secret":
            await cmdPeriodSecret(args.format);
            return;
        case "generate-all":
            await cmdAll(args.format);
            return;
        default:
            process.stderr.write(`Unknown command: ${args.subcommand}\n\n${USAGE}`);
            process.exit(1);
    }
}

main().catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
});
