<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * The resourceJWT `data` member (docs/spec--core-protocol.md §4.1): a
 * non-array JSON object of publisher metadata, signed as given.
 *
 * In PHP the root is an array that is not a non-empty list, or a stdClass.
 * Below the root a list array is a JSON array, any other array or a stdClass
 * is a JSON object, and an empty array is an empty JSON array: write an empty
 * object as `new \stdClass()`. Scalars are null, booleans, integers, finite
 * floats and well-formed UTF-8 strings. Anything else is refused, as the
 * reference refuses a value that is not a plain JSON tree.
 *
 * @internal
 */
final class ResourceData
{
    private const INVALID = 'resource data is a non-array plain JSON object with no omitted or runtime-defined members';

    /**
     * A detached copy: JSON objects as stdClass, arrays as lists.
     */
    public static function snapshot(mixed $data): \stdClass
    {
        if (!self::isRecord($data)) {
            throw new PublisherException(self::INVALID);
        }
        self::check($data, 0);
        try {
            $copy = json_decode(Json::encode((object) $data), false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new PublisherException(self::INVALID);
        }
        if (!$copy instanceof \stdClass) {
            throw new PublisherException(self::INVALID);
        }
        return $copy;
    }

    /**
     * A value that is a JSON object at the root: what the Sesamy member checks read.
     */
    public static function isRecord(mixed $data): bool
    {
        return $data instanceof \stdClass
            || (is_array($data) && ($data === [] || !array_is_list($data)));
    }

    private static function check(mixed $value, int $depth): void
    {
        if ($depth > 500) {
            throw new PublisherException(self::INVALID);
        }
        if ($value === null || is_bool($value) || is_int($value)) {
            return;
        }
        if (is_float($value)) {
            if (!is_finite($value)) {
                throw new PublisherException(self::INVALID);
            }
            return;
        }
        if (is_string($value)) {
            if (!Names::isUtf8($value)) {
                throw new PublisherException(self::INVALID);
            }
            return;
        }
        if ($value instanceof \stdClass) {
            $value = get_object_vars($value);
        } elseif (!is_array($value)) {
            throw new PublisherException(self::INVALID);
        }
        foreach ($value as $key => $member) {
            if (is_string($key) && !Names::isUtf8($key)) {
                throw new PublisherException(self::INVALID);
            }
            self::check($member, $depth + 1);
        }
    }
}
