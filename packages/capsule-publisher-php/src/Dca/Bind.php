<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * BIND, the coordinate a sealed-key envelope opens at
 * (docs/spec--sealed-key-envelopes.md §3).
 *
 *     content: dca-bind-key-envelope|c|renderId|contentName
 *     period:  dca-bind-key-envelope|p|renderId|accessGroup|t
 *
 * §3.2: fields joined by one `|`, no other framing; every variable field
 * excludes `|`, which the identifier and label grammars already ban.
 *
 * @internal
 */
final class Bind
{
    private const IDENTIFIER = 'dca-bind-key-envelope';

    public static function content(string $renderId, string $contentName): string
    {
        return implode('|', [self::IDENTIFIER, 'c', $renderId, self::field(Names::isName($contentName), $contentName)]);
    }

    public static function period(string $renderId, string $accessGroup, string $t): string
    {
        return implode('|', [
            self::IDENTIFIER,
            'p',
            $renderId,
            self::field(Names::isName($accessGroup), $accessGroup),
            self::field(Names::isPeriodLabel($t), $t),
        ]);
    }

    private static function field(bool $admitted, string $value): string
    {
        if (!$admitted || str_contains($value, '|')) {
            throw new PublisherException("BIND field \"$value\" is not valid for this binding");
        }
        return $value;
    }
}
