// Sesamy-owned declaration for the vendored recipient-grant issuer (not
// upstream). See ../../integration-issuer/createIssuerCore.d.ts for why.

import type {
  AccessPolicy,
  PublisherRegistration,
} from '../../integration-issuer/createIssuerCore.js';
import type { GrantRecord } from './signedGrant.js';

/** A publisher registration with the stable id grant records are bound to. */
export interface GrantRegistration extends PublisherRegistration {
  registrationId: string;
}

export interface RecipientGrantIssuerConfig {
  issuerId: string;
  operatingIssuerNames: string[];
  grants: {
    get(
      reference: string,
      options: { nowMs: number }
    ): GrantRecord | null | undefined | Promise<GrantRecord | null | undefined>;
  };
  /** Called with the grant's names only; its period grants are always dropped. */
  accessPolicy: AccessPolicy<any, any, any>;
}

export interface RecipientGrantUnlockInput {
  /** The raw DCA request document. */
  document: string;
  registration: GrantRegistration;
  /** The Authorization field value; an array stands for duplicate fields. */
  authorization: string | string[] | undefined;
  /** The browser Origin, when one was sent. */
  observedOrigin?: string;
  /** Passed to `accessPolicy` as its context. */
  policyContext?: unknown;
  capturedAtMs?: number;
}

export function createRecipientGrantIssuer(config: RecipientGrantIssuerConfig): {
  unlock(
    input: RecipientGrantUnlockInput
  ): Promise<{ status: number; body: Record<string, unknown> }>;
};
