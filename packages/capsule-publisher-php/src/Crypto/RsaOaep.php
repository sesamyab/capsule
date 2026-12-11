<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Crypto;

use OpenSSLAsymmetricKey;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * RSA-OAEP with SHA-256, MGF1-SHA-256 and an empty label.
 *
 * ext-openssl pads OAEP with SHA-1 only (before PHP 8.5), so EME-OAEP
 * encoding (RFC 8017 §7.1.1) is done here and openssl performs the raw
 * public-key operation under OPENSSL_NO_PADDING.
 */
final class RsaOaep
{
    private const HASH_BYTES = 32;

    /**
     * @param int $modulusBytes the modulus width k in bytes, the ciphertext width
     */
    public static function encrypt(string $message, OpenSSLAsymmetricKey $publicKey, int $modulusBytes): string
    {
        $encoded = self::encode($message, $modulusBytes, random_bytes(self::HASH_BYTES));
        $ciphertext = '';
        if (!openssl_public_encrypt($encoded, $ciphertext, $publicKey, OPENSSL_NO_PADDING)) {
            throw new PublisherException('RSA-OAEP encryption failed');
        }
        if (strlen($ciphertext) !== $modulusBytes) {
            throw new PublisherException('RSA-OAEP produced ' . strlen($ciphertext) . " bytes, expected $modulusBytes");
        }
        return $ciphertext;
    }

    /**
     * EME-OAEP encoding, RFC 8017 §7.1.1 step 2, with an empty label.
     */
    public static function encode(string $message, int $modulusBytes, string $seed): string
    {
        $hLen = self::HASH_BYTES;
        $mLen = strlen($message);
        if ($mLen > $modulusBytes - 2 * $hLen - 2) {
            throw new \InvalidArgumentException('message too long for RSA-OAEP');
        }
        if (strlen($seed) !== $hLen) {
            throw new \InvalidArgumentException("OAEP seed must be $hLen bytes");
        }
        $lHash = hash('sha256', '', true);
        $ps = str_repeat("\x00", $modulusBytes - $mLen - 2 * $hLen - 2);
        $db = $lHash . $ps . "\x01" . $message;
        $maskedDb = $db ^ self::mgf1($seed, $modulusBytes - $hLen - 1);
        $maskedSeed = $seed ^ self::mgf1($maskedDb, $hLen);
        return "\x00" . $maskedSeed . $maskedDb;
    }

    /** MGF1 with SHA-256, RFC 8017 §B.2.1. */
    private static function mgf1(string $seed, int $length): string
    {
        $out = '';
        for ($counter = 0; strlen($out) < $length; $counter++) {
            $out .= hash('sha256', $seed . pack('N', $counter), true);
        }
        return substr($out, 0, $length);
    }
}
