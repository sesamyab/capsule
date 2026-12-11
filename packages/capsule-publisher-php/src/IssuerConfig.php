<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * One issuer the publisher seals keys for, exchanged out of band. Mirrors
 * `DcaIssuerConfig`.
 */
final class IssuerConfig
{
    /**
     * @param string                $issuerName   the name the issuer operates under, e.g. "sesamy"
     * @param string                $keyId        the id of the issuer's opening key; travels as the issuer block's `keyId`
     * @param string                $publicKeyPem the issuer's SPKI public key, PEM: ECDH P-256 or RSA (2048 bits or more).
     *                                            The envelope algorithm is read from the key.
     * @param array<string,int>|null $limits      caps on one unlock request that the issuer accepts at least:
     *                                            `maxEntries` (16), `maxEntriesPerGroup` (4), `maxBodyBytes` (65536)
     */
    public function __construct(
        public readonly string $issuerName,
        public readonly string $keyId,
        public readonly string $publicKeyPem,
        public readonly ?array $limits = null,
    ) {
    }
}
