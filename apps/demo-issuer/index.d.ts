export interface DemoIssuerConfig {
  issuerName: string;
  /** The id publishers seal keys under, and its ECDH P-256 private key (PKCS8 PEM). */
  keyId: string;
  openingKeyPem: string;
  publisher: {
    origin: string;
    signingKid: string;
    /** ES256 public key (SPKI PEM) that verifies the publisher's resourceJWTs and share grants. */
    signingPublicKeyPem: string;
  };
  /** The access group of a signed resourceId, or undefined for an unknown one. */
  accessGroupFor: (resourceId: string) => string | undefined;
}

export interface DemoIssuer {
  /**
   * Answer one DCA v1 unlock request. `?access=article` returns the article's
   * content keys and `?access=tier` the tier's period keys, where a real issuer
   * would look up what the reader has bought. Without either it is refused.
   * `Authorization: Bearer` carries a share grant instead.
   */
  unlock(request: Request): Promise<Response>;
}

export function createDemoIssuer(config: DemoIssuerConfig): Promise<DemoIssuer>;
