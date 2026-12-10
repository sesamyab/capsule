<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * Publisher configuration. Mirrors `DcaPublisherConfig` of
 * `@sesamy/capsule-server`; `new Publisher($config)` checks it.
 */
final class PublisherConfig
{
    /**
     * @param string             $origin          canonical https origin of the site, e.g. "https://www.acme-news.example"
     * @param string             $signingKeyPem   ES256 (ECDSA P-256) private key, PEM. Signs resourceJWTs and share grants.
     * @param string             $signingKid      the `kid` header of every resourceJWT and share grant
     * @param list<IssuerConfig> $issuers         every issuer gets every item's content key and every access group's period keys
     * @param string|null        $periodKeySecret 32 random bytes, base64 or base64url. Period keys are derived from it. Required
     *                                            when an item names accessGroups. Unique to this site, the same on every node.
     * @param int                $periodMinutes   period length in minutes; divides 1440, at least 5. The same on every node.
     */
    public function __construct(
        public readonly string $origin,
        public readonly string $signingKeyPem,
        public readonly string $signingKid,
        public readonly array $issuers,
        public readonly ?string $periodKeySecret = null,
        public readonly int $periodMinutes = 60,
    ) {
    }
}
