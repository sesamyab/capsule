<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * One item of a render. Mirrors `DcaRenderItem`.
 *
 * The value is sealed as the octets given; PHP does not tell text from bytes,
 * so a text value is expected to be UTF-8 already.
 */
final class ContentItem
{
    /**
     * @param string       $name         the item's contentName
     * @param string       $value        the plaintext octets
     * @param string       $contentType  handling metadata carried beside the ciphertext
     * @param list<string> $accessGroups groups whose period keys also wrap this item's content key
     */
    public function __construct(
        public readonly string $name,
        public readonly string $value,
        public readonly string $contentType = 'text/html',
        public readonly array $accessGroups = [],
    ) {
    }
}
