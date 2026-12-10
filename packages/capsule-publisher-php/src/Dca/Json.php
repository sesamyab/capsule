<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

/**
 * JSON as the reference writes it with `JSON.stringify`: no whitespace, `/`
 * and non-ASCII (U+2028 and U+2029 included) left unescaped. Strings, member
 * order and integers come out byte for byte the same; a float may be spelled
 * differently with the same value (`1.0e+25` for `1e+25`), which
 * js/PORTING.md "Markup writer values" admits.
 *
 * @internal
 */
final class Json
{
    private const FLAGS = JSON_UNESCAPED_SLASHES
        | JSON_UNESCAPED_UNICODE
        | JSON_UNESCAPED_LINE_TERMINATORS
        | JSON_THROW_ON_ERROR;

    /**
     * @throws \JsonException
     */
    public static function encode(mixed $value): string
    {
        return json_encode($value, self::FLAGS);
    }
}
