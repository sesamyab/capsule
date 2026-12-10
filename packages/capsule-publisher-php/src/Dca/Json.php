<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

/**
 * JSON close to what the reference writes with `JSON.stringify`: no
 * whitespace, and `/` and non-ASCII (U+2028 and U+2029 included) left
 * unescaped, so strings and integers are spelled byte for byte the same.
 * Where PHP differs, the decoded value is the same, which js/PORTING.md
 * "Markup writer values" admits:
 *
 * - a float may be spelled differently (`1.0e+25` for `1e+25`, `-0` for `0`);
 * - object members keep PHP's insertion order, where JavaScript moves
 *   integer-like keys ("2", "10") ahead of the others in ascending order;
 * - a PHP array that is not a list (`[0 => 'a', 2 => 'b']`, or a list after
 *   `unset()`) is written as an object, `{"0":"a","2":"b"}`.
 *
 * The signed resourceJWT carries these bytes, so the signature still covers
 * exactly what was written.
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
