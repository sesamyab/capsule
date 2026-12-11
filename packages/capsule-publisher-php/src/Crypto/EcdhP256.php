<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Crypto;

use OpenSSLAsymmetricKey;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * ECDH on the NIST P-256 curve (prime256v1).
 *
 * Wraps PHP's openssl ECDH in the terms the sealed-key envelope uses: raw
 * 65-byte uncompressed public points (`0x04 || x || y`) and 32-byte shared
 * secrets.
 */
final class EcdhP256
{
    public const SHARED_SECRET_LEN = 32;
    private const COORD_LEN = 32;

    /**
     * Generate a fresh ephemeral P-256 private key.
     */
    public static function generateEphemeral(): OpenSSLAsymmetricKey
    {
        $privateKey = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        if ($privateKey === false) {
            throw new PublisherException('Failed to generate ECDH P-256 keypair');
        }
        return $privateKey;
    }

    /**
     * Derive a 32-byte ECDH shared secret (the x-coordinate of $priv * $pub).
     */
    public static function deriveSharedSecret(OpenSSLAsymmetricKey $privateKey, OpenSSLAsymmetricKey $issuerPublicKey): string
    {
        $secret = openssl_pkey_derive($issuerPublicKey, $privateKey, self::SHARED_SECRET_LEN);
        if ($secret === false) {
            throw new PublisherException('ECDH derivation failed');
        }
        // Some openssl builds may return the secret without left-padding when
        // the leading byte is zero. Normalise to a fixed 32 bytes.
        return self::leftPad($secret, self::SHARED_SECRET_LEN);
    }

    /**
     * The uncompressed point `0x04 || x || y` of a P-256 key.
     */
    public static function rawFromKey(OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC) {
            throw new \InvalidArgumentException('Key is not EC');
        }
        $x = self::leftPad((string) ($details['ec']['x'] ?? ''), self::COORD_LEN);
        $y = self::leftPad((string) ($details['ec']['y'] ?? ''), self::COORD_LEN);
        return "\x04" . $x . $y;
    }

    private static function leftPad(string $bytes, int $length): string
    {
        if (strlen($bytes) === $length) {
            return $bytes;
        }
        if (strlen($bytes) > $length) {
            // Some builds return secrets longer than expected when leading byte represents sign — never expected for P-256 but handle defensively.
            throw new \InvalidArgumentException('value longer than target length');
        }
        return str_repeat("\x00", $length - strlen($bytes)) . $bytes;
    }
}
