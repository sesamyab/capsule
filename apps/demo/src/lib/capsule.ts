/**
 * DCA v1 publisher and issuer for the demo app.
 *
 * The demo plays both roles. On a real site the publisher runs in the CMS and
 * the issuer is a separate service (such as Sesamy) with its own private key.
 *
 * Keys are resolved on the first request so that `next build` can
 * collect pages without crashing when env vars are absent.
 */

import {
  createDcaPublisher,
  exportP256KeyPairPem,
  generateEcdhP256KeyPair,
  generateEcdsaP256KeyPair,
  type DcaPublisher,
} from "@sesamy/capsule-server";
import { createDemoIssuer, type DemoIssuer } from "@sesamy/demo-issuer";
import { articles } from "./articles";

export const DEMO_ISSUER_NAME = "sesamy-demo";
const DEMO_KEY_ID = "demo-2026";
const DEMO_SIGNING_KID = "demo-signing-2026";

interface DcaKeys {
  /** ES256 key pair: the publisher signs pages and share grants. */
  signingPrivateKeyPem: string;
  signingPublicKeyPem: string;
  /** ECDH P-256 key pair: the publisher seals keys to it, the issuer opens them. */
  issuerPrivateKeyPem: string;
  issuerPublicKeyPem: string;
  /** 32 random bytes, base64. Publisher only: period keys are derived from it. */
  periodKeySecret: string;
}

async function loadKeys(): Promise<DcaKeys> {
  const {
    PUBLISHER_ES256_PRIVATE_KEY,
    PUBLISHER_ES256_PUBLIC_KEY,
    ISSUER_ECDH_PRIVATE_KEY,
    ISSUER_ECDH_PUBLIC_KEY,
    PERIOD_SECRET,
  } = process.env;
  if (
    PUBLISHER_ES256_PRIVATE_KEY &&
    PUBLISHER_ES256_PUBLIC_KEY &&
    ISSUER_ECDH_PRIVATE_KEY &&
    ISSUER_ECDH_PUBLIC_KEY &&
    PERIOD_SECRET
  ) {
    return {
      signingPrivateKeyPem: PUBLISHER_ES256_PRIVATE_KEY,
      signingPublicKeyPem: PUBLISHER_ES256_PUBLIC_KEY,
      issuerPrivateKeyPem: ISSUER_ECDH_PRIVATE_KEY,
      issuerPublicKeyPem: ISSUER_ECDH_PUBLIC_KEY,
      periodKeySecret: PERIOD_SECRET,
    };
  }

  if (process.env.NODE_ENV !== "development") {
    throw new Error(
      "DCA keys are required in production: PUBLISHER_ES256_PRIVATE_KEY, " +
        "PUBLISHER_ES256_PUBLIC_KEY, ISSUER_ECDH_PRIVATE_KEY, ISSUER_ECDH_PUBLIC_KEY " +
        "and PERIOD_SECRET. Generate them with `pnpm generate-keys`.",
    );
  }

  console.warn("[capsule] DCA keys not set — generating ephemeral keys (dev only)");
  const [signing, issuer] = await Promise.all([
    generateEcdsaP256KeyPair().then((kp) => exportP256KeyPairPem(kp.privateKey, kp.publicKey)),
    generateEcdhP256KeyPair().then((kp) => exportP256KeyPairPem(kp.privateKey, kp.publicKey)),
  ]);
  return {
    signingPrivateKeyPem: signing.privateKeyPem,
    signingPublicKeyPem: signing.publicKeyPem,
    issuerPrivateKeyPem: issuer.privateKeyPem,
    issuerPublicKeyPem: issuer.publicKeyPem,
    periodKeySecret: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64"),
  };
}

// On globalThis: Next.js bundles pages and API routes separately, and in
// development each would otherwise generate its own ephemeral keys.
const store = globalThis as typeof globalThis & { __capsuleDemoKeys?: Promise<DcaKeys> };

function getKeys(): Promise<DcaKeys> {
  return (store.__capsuleDemoKeys ??= loadKeys());
}

/**
 * The origin to sign, from the request's Host header. A real publisher
 * configures its one origin; the demo also runs on preview URLs and localhost.
 *
 * Share grants only work when the page's own origin is the signed one, and
 * signed origins are https. On http://localhost everything else works.
 */
export function originOf(headers: Headers): string {
  return `https://${headers.get("host")}`;
}

export async function getPublisher(origin: string): Promise<DcaPublisher> {
  const keys = await getKeys();
  return createDcaPublisher({
    origin,
    signingKeyPem: keys.signingPrivateKeyPem,
    signingKid: DEMO_SIGNING_KID,
    periodKeySecret: keys.periodKeySecret,
    issuers: [
      { issuerName: DEMO_ISSUER_NAME, keyId: DEMO_KEY_ID, publicKeyPem: keys.issuerPublicKeyPem },
    ],
  });
}

export async function getIssuer(origin: string): Promise<DemoIssuer> {
  const keys = await getKeys();
  return createDemoIssuer({
    issuerName: DEMO_ISSUER_NAME,
    keyId: DEMO_KEY_ID,
    openingKeyPem: keys.issuerPrivateKeyPem,
    publisher: {
      origin,
      signingKid: DEMO_SIGNING_KID,
      signingPublicKeyPem: keys.signingPublicKeyPem,
    },
    accessGroupFor: (resourceId) => articles[resourceId]?.tier,
  });
}
