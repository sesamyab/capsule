<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * Identifier and value grammars shared by the publisher's wire members.
 *
 * @internal
 */
final class Names
{
    /** docs/spec--data-format.md §2.1: one grammar for contentName, accessGroup and issuerName. */
    public const PATTERN = '/^[a-zA-Z][a-zA-Z0-9_:-]*$/';

    /** docs/spec--data-format.md §2.1: an identifier has 1 to 64 characters. */
    public const MAX_LENGTH = 64;

    /** docs/spec-profile--period-keys.md §5.5: period-t = 6DIGIT "T" 4DIGIT. */
    private const PERIOD_LABEL = '/^\d{6}T\d{4}$/';

    public static function isName(mixed $value): bool
    {
        return is_string($value)
            && strlen($value) <= self::MAX_LENGTH
            && preg_match(self::PATTERN, $value) === 1
            && !str_ends_with($value, "\n");
    }

    public static function contentName(mixed $value): string
    {
        return self::validate($value, 'contentName');
    }

    public static function accessGroup(mixed $value): string
    {
        return self::validate($value, 'accessGroup');
    }

    public static function issuerName(mixed $value): string
    {
        return self::validate($value, 'issuerName');
    }

    /**
     * docs/spec--core-protocol.md §4.1: a resourceId is a non-empty string of
     * Unicode scalar values. In PHP that is non-empty, well-formed UTF-8.
     */
    public static function isResourceId(mixed $value): bool
    {
        return is_string($value) && $value !== '' && self::isUtf8($value);
    }

    public static function resourceId(mixed $value): string
    {
        if (self::isResourceId($value)) {
            return $value;
        }
        throw new PublisherException(
            'resourceId ' . self::quote($value) . ' is not a non-empty Unicode scalar string',
        );
    }

    public static function isPeriodLabel(mixed $value): bool
    {
        return is_string($value) && preg_match(self::PERIOD_LABEL, $value) === 1 && !str_ends_with($value, "\n");
    }

    public static function isUtf8(string $value): bool
    {
        return preg_match('//u', $value) === 1;
    }

    /**
     * Length in UTF-16 code units, the unit the reference's string limits count.
     * Only meaningful for well-formed UTF-8.
     */
    public static function utf16Length(string $value): int
    {
        $codePoints = preg_match_all('/./su', $value);
        $supplementary = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value);
        return (int) $codePoints + (int) $supplementary;
    }

    private static function validate(mixed $value, string $kind): string
    {
        if (is_string($value) && strlen($value) > self::MAX_LENGTH) {
            throw new PublisherException(
                "$kind " . self::quote($value) . ' is not at most ' . self::MAX_LENGTH . ' characters',
            );
        }
        if (!self::isName($value)) {
            throw new PublisherException("$kind " . self::quote($value) . ' is not ' . self::PATTERN);
        }
        return $value;
    }

    private static function quote(mixed $value): string
    {
        $json = json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        return $json === false ? get_debug_type($value) : $json;
    }
}
