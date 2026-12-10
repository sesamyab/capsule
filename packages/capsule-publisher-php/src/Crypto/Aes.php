<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Crypto;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * AES-GCM with a 12-byte nonce and a 16-byte tag appended to the ciphertext.
 * The caller states the key width: 16 bytes for AES-128, 32 for AES-256.
 */
final class Aes
{
    public const NONCE_BYTES = 12;
    public const TAG_BYTES = 16;

    public static function gcmEncrypt(string $plaintext, string $key, string $nonce, string $aad = '', int $keyBytes = 16): string
    {
        $cipher = self::cipher($key, $nonce, $keyBytes);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, $cipher, $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, self::TAG_BYTES);
        if ($ciphertext === false) {
            throw new PublisherException('AES-GCM encryption failed: ' . self::lastOpensslError());
        }
        return $ciphertext . $tag;
    }

    public static function gcmDecrypt(string $ciphertextWithTag, string $key, string $nonce, string $aad = '', int $keyBytes = 16): string
    {
        $cipher = self::cipher($key, $nonce, $keyBytes);
        if (strlen($ciphertextWithTag) < self::TAG_BYTES) {
            throw new \InvalidArgumentException('ciphertext shorter than GCM tag');
        }
        $tag = substr($ciphertextWithTag, -self::TAG_BYTES);
        $body = substr($ciphertextWithTag, 0, -self::TAG_BYTES);
        $plaintext = openssl_decrypt($body, $cipher, $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
        if ($plaintext === false) {
            throw new PublisherException('AES-GCM decryption failed: ' . self::lastOpensslError());
        }
        return $plaintext;
    }

    private static function cipher(string $key, string $nonce, int $keyBytes): string
    {
        if ($keyBytes !== 16 && $keyBytes !== 32) {
            throw new \InvalidArgumentException("an AES-GCM key is 16 or 32 bytes wide, and this call states $keyBytes");
        }
        if (strlen($key) !== $keyBytes) {
            throw new \InvalidArgumentException('AES-' . ($keyBytes * 8) . "-GCM needs a $keyBytes-byte key, got " . strlen($key));
        }
        if (strlen($nonce) !== self::NONCE_BYTES) {
            throw new \InvalidArgumentException('AES-GCM needs a ' . self::NONCE_BYTES . '-byte nonce, got ' . strlen($nonce));
        }
        return $keyBytes === 16 ? 'aes-128-gcm' : 'aes-256-gcm';
    }

    private static function lastOpensslError(): string
    {
        $msg = '';
        while (($err = openssl_error_string()) !== false) {
            $msg = $err;
        }
        return $msg;
    }
}
