<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * One render. Mirrors `DcaRenderInput`.
 */
final class RenderOptions
{
    /**
     * @param string                       $resourceId the article's id
     * @param array<mixed>|\stdClass       $data       a JSON object, signed into the resourceJWT as `data`. Sesamy reads
     *                                                 `entitlementScopes` (list of strings), `paywallUrl` and `resourceUrl`
     *                                                 (https URLs), checked when present. Nested empty objects are `new \stdClass()`.
     * @param list<ContentItem>            $items
     */
    public function __construct(
        public readonly string $resourceId,
        public readonly array|\stdClass $data,
        public readonly array $items,
    ) {
    }
}
