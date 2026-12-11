<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * One rendered page. Mirrors `DcaRenderOutput`.
 */
final class RenderResult
{
    /**
     * @param array<string, mixed>  $dcaData       the `dca-data` object; `resource.data` is a stdClass tree
     * @param array<string, string> $sealedContent base64url ciphertext by contentName
     * @param string                $markup        the `dca-data` and `dca-sealed-content` script carriers, ready to embed
     */
    public function __construct(
        public readonly array $dcaData,
        public readonly array $sealedContent,
        public readonly string $markup,
    ) {
    }
}
