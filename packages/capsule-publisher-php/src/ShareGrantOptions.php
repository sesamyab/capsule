<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * A `dca-share+jwt` recipient grant to mint. Mirrors `DcaShareGrantInput`.
 * Give exactly one of `expiresInSeconds` and `expiresAt`.
 */
final class ShareGrantOptions
{
    /**
     * @param list<string>             $contentNames     1 to 64 distinct contentNames the grant opens
     * @param int|null                 $expiresInSeconds lifetime in whole seconds from now
     * @param \DateTimeInterface|null  $expiresAt        expiry instant, in the future
     * @param \DateTimeInterface|null  $notBefore        the grant is not valid before this instant (`nbf`)
     * @param string|null              $issuingAuthority the issuing authority namespace (`iss`)
     * @param string|list<string>|null $audience         the logical relying application(s) (`aud`)
     */
    public function __construct(
        public readonly string $resourceId,
        public readonly array $contentNames,
        public readonly ?int $expiresInSeconds = null,
        public readonly ?\DateTimeInterface $expiresAt = null,
        public readonly ?\DateTimeInterface $notBefore = null,
        public readonly ?string $issuingAuthority = null,
        public readonly string|array|null $audience = null,
    ) {
    }
}
