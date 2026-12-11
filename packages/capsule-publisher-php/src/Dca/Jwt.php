<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use OpenSSLAsymmetricKey;
use Sesamy\Capsule\Publisher\Crypto\EcdsaP256;
use Sesamy\Capsule\Publisher\Crypto\Encoding;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * Compact ES256 JWS: the resourceJWT and the recipient grant.
 *
 * @internal
 */
final class Jwt
{
    private const SHARE_TYP = 'dca-share+jwt';
    private const MAX_GRANT_CHARS = 8192;
    private const MAX_CONTENT_NAMES = 64;
    private const MAX_IDENTIFIER = 256;
    private const MAX_SAFE_INTEGER = 9007199254740991;

    /**
     * docs/spec--core-protocol.md §4.1: header {"alg":"ES256","typ":"JWT","kid":kid},
     * the resource object as the payload, and the ECDSA P-256 / SHA-256
     * signature in its 64-octet r || s form (RFC 7518 §3.4), not DER.
     */
    public static function signResource(array $resource, OpenSSLAsymmetricKey $signingKey, string $kid): string
    {
        return self::sign(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => $kid], $resource, $signingKey);
    }

    /**
     * docs/spec-profile--recipient-grant-unlock.md §2.1: header
     * {"typ":"dca-share+jwt","alg":"ES256","kid":kid}; the claims as given, then
     * a fresh `jti` of 128 random bits. The claims are checked against the
     * profile before signing, and the token is at most 8192 characters.
     *
     * @param array<string, mixed> $claims
     */
    public static function mintRecipientGrant(array $claims, OpenSSLAsymmetricKey $signingKey, string $kid): string
    {
        if (!self::isIdentifier($kid)) {
            throw new PublisherException('signed grant needs authorized scope and a configured signing key');
        }
        if (array_key_exists('jti', $claims)) {
            throw new PublisherException('the signer generates each grant identifier');
        }
        $claims['jti'] = Encoding::toBase64Url(random_bytes(16));
        if (!self::isValidGrant($claims)) {
            throw new PublisherException('sharing scope was not authorized');
        }
        $token = self::sign(['typ' => self::SHARE_TYP, 'alg' => 'ES256', 'kid' => $kid], $claims, $signingKey);
        if (strlen($token) > self::MAX_GRANT_CHARS) {
            throw new PublisherException('sharing grant exceeds size limit');
        }
        return $token;
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     */
    private static function sign(array $header, array $payload, OpenSSLAsymmetricKey $signingKey): string
    {
        $signingInput = Encoding::toBase64Url(Json::encode($header)) . '.' . Encoding::toBase64Url(Json::encode($payload));
        return $signingInput . '.' . Encoding::toBase64Url(EcdsaP256::sign($signingInput, $signingKey));
    }

    /** @param array<string, mixed> $claims */
    private static function isValidGrant(array $claims): bool
    {
        $nbf = $claims['nbf'] ?? null;
        $aud = $claims['aud'] ?? null;
        return self::isIdentifier($claims['publisher'] ?? null)
            && Names::isResourceId($claims['sub'] ?? null)
            && self::isContentNames($claims['contentNames'] ?? null)
            && self::isTime($claims['iat'] ?? null)
            && self::isTime($claims['exp'] ?? null)
            && $claims['iat'] < $claims['exp']
            && (!array_key_exists('nbf', $claims) || (self::isTime($nbf) && $nbf < $claims['exp']))
            && preg_match('/^[A-Za-z0-9_-]{22,256}\z/', (string) $claims['jti']) === 1
            && (!array_key_exists('iss', $claims) || self::isIdentifier($claims['iss']))
            && (!array_key_exists('aud', $claims) || self::isIdentifier($aud) || self::isAudienceList($aud));
    }

    private static function isContentNames(mixed $value): bool
    {
        if (!is_array($value) || !array_is_list($value) || $value === [] || count($value) > self::MAX_CONTENT_NAMES) {
            return false;
        }
        foreach ($value as $name) {
            if (!Names::isName($name)) {
                return false;
            }
        }
        return count(array_unique($value)) === count($value);
    }

    private static function isAudienceList(mixed $value): bool
    {
        if (!is_array($value) || !array_is_list($value) || $value === []) {
            return false;
        }
        foreach ($value as $entry) {
            if (!self::isIdentifier($entry)) {
                return false;
            }
        }
        return count(array_unique($value)) === count($value);
    }

    /** Non-empty, at most 256 UTF-16 units, no U+0000 through U+001F. */
    private static function isIdentifier(mixed $value): bool
    {
        return is_string($value)
            && $value !== ''
            && Names::isUtf8($value)
            && Names::utf16Length($value) <= self::MAX_IDENTIFIER
            && preg_match('/[\x00-\x1f]/', $value) !== 1;
    }

    private static function isTime(mixed $value): bool
    {
        return is_int($value) && $value >= 0 && $value <= self::MAX_SAFE_INTEGER;
    }
}
