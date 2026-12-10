<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use OpenSSLAsymmetricKey;
use Sesamy\Capsule\Publisher\Crypto\Aes;
use Sesamy\Capsule\Publisher\Crypto\EcdhP256;
use Sesamy\Capsule\Publisher\Crypto\Encoding;
use Sesamy\Capsule\Publisher\Crypto\RsaOaep;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * Publisher-to-issuer sealed-key envelopes
 * (docs/spec--sealed-key-envelopes.md §4 and §5). Every envelope carries one
 * 16-octet key and is committed to its BIND.
 *
 * @internal
 */
final class KeySealing
{
    public const ECDH_P256 = 'ecdh-p256';
    public const RSA_OAEP = 'rsa-oaep';

    private const SEALED_KEY_BYTES = 16;
    private const RSA_MODULUS_BITS_FLOOR = 2048;
    private const OAEP_OVERHEAD = 2 * 32 + 2;

    /**
     * Import an issuer's SPKI public key and read its envelope algorithm off
     * the key: EC P-256 seals ECDH P-256 envelopes, RSA seals RSA-OAEP ones
     * (§2.1). The PEM label is not trusted; the DER must parse as SPKI.
     *
     * @return array{algorithm: string, key: OpenSSLAsymmetricKey, modulusBits: int}
     */
    public static function importIssuerKey(string $issuerName, string $publicKeyPem): array
    {
        $refused = "issuer \"$issuerName\" publicKeyPem is not an ECDH P-256 or RSA SPKI public key";
        $body = preg_replace('/-----(?:BEGIN|END) [A-Z ]+-----|\s+/', '', $publicKeyPem);
        $der = base64_decode((string) $body, true);
        if ($der === false || $der === '') {
            throw new PublisherException($refused);
        }
        $spki = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = @openssl_pkey_get_public($spki);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        while (openssl_error_string() !== false) {
            // drain the openssl error queue a failed import leaves behind
        }
        if ($key === false || $details === false) {
            throw new PublisherException($refused);
        }
        if ($details['type'] === OPENSSL_KEYTYPE_EC && ($details['ec']['curve_name'] ?? null) === 'prime256v1') {
            return ['algorithm' => self::ECDH_P256, 'key' => $key, 'modulusBits' => 0];
        }
        if ($details['type'] === OPENSSL_KEYTYPE_RSA) {
            return ['algorithm' => self::RSA_OAEP, 'key' => $key, 'modulusBits' => (int) $details['bits']];
        }
        throw new PublisherException($refused);
    }

    /**
     * Seal one 16-octet key to an issuer at a BIND; base64url out.
     *
     * @param ?OpenSSLAsymmetricKey $ephemeral a fixed ECDH ephemeral key, for
     *   reproducing test vectors only; every production envelope gets a fresh one
     */
    public static function seal(
        string $keyBytes,
        string $algorithm,
        OpenSSLAsymmetricKey $issuerKey,
        int $modulusBits,
        string $bind,
        ?OpenSSLAsymmetricKey $ephemeral = null,
    ): string {
        if (strlen($keyBytes) !== self::SEALED_KEY_BYTES) {
            throw new PublisherException('this envelope carries exactly ' . self::SEALED_KEY_BYTES . ' octets, and this payload is ' . strlen($keyBytes));
        }
        return Encoding::toBase64Url(match ($algorithm) {
            self::ECDH_P256 => self::sealEcdh($keyBytes, $issuerKey, $bind, $ephemeral),
            self::RSA_OAEP => self::sealRsa($keyBytes, $issuerKey, $modulusBits, $bind),
            default => throw new PublisherException("keySealing has no $algorithm"),
        });
    }

    /**
     * §4: a fresh ephemeral P-256 pair per envelope; the 32-octet ECDH
     * x-coordinate is the AES-256-GCM key, with no KDF; twelve zero nonce
     * octets; BIND as the additional data. Envelope: the 65-octet uncompressed
     * ephemeral point, then ciphertext || tag: 97 octets.
     */
    private static function sealEcdh(string $keyBytes, OpenSSLAsymmetricKey $issuerKey, string $bind, ?OpenSSLAsymmetricKey $ephemeral): string
    {
        $ephemeral ??= EcdhP256::generateEphemeral()['privateKey'];
        $sharedX = EcdhP256::deriveSharedSecret($ephemeral, $issuerKey);
        $sealed = Aes::gcmEncrypt($keyBytes, $sharedX, str_repeat("\x00", Aes::NONCE_BYTES), $bind, 32);
        return EcdhP256::rawFromKey($ephemeral) . $sealed;
    }

    /**
     * §5: RSA-OAEP, SHA-256, MGF1-SHA-256, empty label, over BIND || key; the
     * envelope is one modulus wide. The modulus is at least 2048 bits, and
     * the plaintext at most k - 66 octets.
     */
    private static function sealRsa(string $keyBytes, OpenSSLAsymmetricKey $issuerKey, int $modulusBits, string $bind): string
    {
        if ($modulusBits < self::RSA_MODULUS_BITS_FLOOR) {
            throw new PublisherException(
                'a sealed-key modulus is at least ' . self::RSA_MODULUS_BITS_FLOOR . " bits, and this key is $modulusBits",
            );
        }
        $width = intdiv($modulusBits + 7, 8);
        $plaintext = $bind . $keyBytes;
        if (strlen($plaintext) > $width - self::OAEP_OVERHEAD) {
            throw new PublisherException(
                'RSA-OAEP over ' . ($width * 8) . ' bits carries ' . ($width - self::OAEP_OVERHEAD)
                . ' bytes at most, and the binding with the key is ' . strlen($plaintext),
            );
        }
        return RsaOaep::encrypt($plaintext, $issuerKey, $width);
    }
}
