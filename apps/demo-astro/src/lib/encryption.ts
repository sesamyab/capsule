/**
 * DCA v1 publisher and issuer singletons and rendering for the Astro demo.
 *
 * The demo plays both roles. On a real site the publisher runs in the CMS and
 * the issuer is a separate service (such as Sesamy) with its own private key.
 *
 * All secrets and key pairs are resolved lazily so that
 * `astro build` works when env vars are absent.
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

/** Signed into every page. Publishers sign an https origin, also when developing on http://localhost. */
export const DEMO_ORIGIN = "https://capsule-astro-demo.sesamy.com";
export const DEMO_ISSUER_NAME = "sesamy-astro-demo";
const DEMO_KEY_ID = "astro-demo-2026";
const DEMO_SIGNING_KID = "astro-demo-signing-2026";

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

  if (!import.meta.env.DEV) {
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

interface Dca {
  publisher: DcaPublisher;
  issuer: DemoIssuer;
}

async function createDca(): Promise<Dca> {
  const keys = await loadKeys();
  const [publisher, issuer] = await Promise.all([
    createDcaPublisher({
      origin: DEMO_ORIGIN,
      signingKeyPem: keys.signingPrivateKeyPem,
      signingKid: DEMO_SIGNING_KID,
      periodKeySecret: keys.periodKeySecret,
      issuers: [
        {
          issuerName: DEMO_ISSUER_NAME,
          keyId: DEMO_KEY_ID,
          publicKeyPem: keys.issuerPublicKeyPem,
        },
      ],
    }),
    createDemoIssuer({
      issuerName: DEMO_ISSUER_NAME,
      keyId: DEMO_KEY_ID,
      openingKeyPem: keys.issuerPrivateKeyPem,
      publisher: {
        origin: DEMO_ORIGIN,
        signingKid: DEMO_SIGNING_KID,
        signingPublicKeyPem: keys.signingPublicKeyPem,
      },
      accessGroupFor: (resourceId) => articles[resourceId]?.tier,
    }),
  ]);
  return { publisher, issuer };
}

let dcaPromise: Promise<Dca> | undefined;

function getDca(): Promise<Dca> {
  return (dcaPromise ??= createDca());
}

export async function getIssuer(): Promise<DemoIssuer> {
  return (await getDca()).issuer;
}

/** Rendered markup by resourceId, kept for the hour its period keys cover. */
const renderCache = new Map<string, { markup: string; hour: number }>();

/**
 * Encrypt an article and return the markup to embed: the `dca-data` and
 * `dca-sealed-content` script elements. Null for an unknown article.
 */
export async function renderDcaArticle(resourceId: string): Promise<string | null> {
  const hour = Math.floor(Date.now() / 3_600_000);
  const cached = renderCache.get(resourceId);
  if (cached?.hour === hour) return cached.markup;

  const article = articles[resourceId];
  if (!article) return null;

  const { publisher } = await getDca();
  const { markup } = await publisher.render({
    resourceId,
    data: { title: article.title, author: article.author },
    items: [{ name: "bodytext", value: article.premiumContent, accessGroups: [article.tier] }],
  });

  renderCache.set(resourceId, { markup, hour });
  return markup;
}
