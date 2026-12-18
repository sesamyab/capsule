// The issuer side of the demos: what a DCA v1 issuer such as Sesamy runs. Both
// demo apps are publisher and issuer in one process, which a real site is not.
//
// Every protocol rule is the vendored reference issuer's. This file supplies
// what it leaves to the host: the publisher and opening keys, and who may read.

import { createIssuerCore } from "../../packages/capsule-server/test-vendor/dca-issuer/integration-issuer/createIssuerCore.js";
import { createRecipientGrantIssuer } from "../../packages/capsule-server/test-vendor/dca-issuer/extensions/recipient-grant/issuer.js";
import { createSignedGrantStore } from "../../packages/capsule-server/test-vendor/dca-issuer/extensions/recipient-grant/signedGrant.js";

const MAX_GRANT_SECONDS = 30 * 24 * 3600;

function importPem(format, pem, algorithm, usages) {
  const base64 = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey(format, der, { ...algorithm, namedCurve: "P-256" }, false, usages);
}

export async function createDemoIssuer({ issuerName, keyId, openingKeyPem, publisher, accessGroupFor }) {
  const openingKey = await importPem("pkcs8", openingKeyPem, { name: "ECDH" }, ["deriveBits"]);
  const signingKey = await importPem("spki", publisher.signingPublicKeyPem, { name: "ECDSA" }, ["verify"]);
  const registration = {
    registrationId: publisher.origin,
    kid: publisher.signingKid,
    publicKey: signingKey,
    origins: [publisher.origin],
    openingKeys: {
      get: (name, id) =>
        name === issuerName && id === keyId
          ? { algorithm: "ecdh-p256", privateKey: openingKey }
          : undefined,
    },
  };

  const { endpoint } = createIssuerCore({
    operatingIssuerNames: [issuerName],
    periodKeyInput: true,
    accessPolicy: {
      // Decides on the signed resourceId, never on anything the page could change.
      decide(claims, requested, { context }) {
        const group = accessGroupFor(claims.resource.resourceId);
        if (group === undefined) return { contentNames: [] };
        // One article: its content keys only, which open nothing else.
        if (context.access === "article") return { contentNames: requested.contentNames };
        // The tier: its period keys, which open every article in the tier for the period.
        if (context.access === "tier" && Object.hasOwn(requested.periodCoordinates, group)) {
          return {
            contentNames: [],
            periodGrants: [{ accessGroup: group, periods: requested.periodCoordinates[group] }],
          };
        }
        return { contentNames: [] };
      },
    },
  });

  const grantIssuer = createRecipientGrantIssuer({
    issuerId: issuerName,
    operatingIssuerNames: [issuerName],
    grants: createSignedGrantStore({
      issuerId: issuerName,
      audience: issuerName,
      keys: {
        [publisher.origin]: {
          [publisher.signingKid]: {
            key: signingKey,
            alg: "ES256",
            purpose: "recipient-unlock",
            publisher: publisher.origin,
            publisherRegistrationId: registration.registrationId,
            issuer: publisher.origin,
            maxLifetimeSeconds: MAX_GRANT_SECONDS,
          },
        },
      },
    }),
    // The verified grant is the access decision; `requested` holds only the names it lists.
    accessPolicy: { decide: (_claims, requested) => ({ contentNames: requested.contentNames }) },
  });

  return {
    /** Answer one unlock request; a Bearer credential is read as a share grant. */
    async unlock(request) {
      const authorization = request.headers.get("authorization") ?? undefined;
      const document = await request.text();
      const { status, body } = authorization
        ? await grantIssuer.unlock({ document, registration, authorization })
        : (
            await endpoint.handleDocument(document, registration, {
              context: { access: new URL(request.url).searchParams.get("access") },
            })
          ).response;
      return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
    },
  };
}
