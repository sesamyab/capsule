<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests\Helpers;

/**
 * An independent implementation of the spec procedures the publisher's
 * output is checked against: ext-openssl and ext-hash only, nothing from
 * src/. Mirrors packages/capsule-server/src/__tests__/support/dca-v1.ts.
 */
final class Spec
{
    public const REPO_ROOT = __DIR__ . '/../../../..';

    public static function fixture(string $path): mixed
    {
        return self::decodeTagged(json_decode((string) file_get_contents(self::REPO_ROOT . '/' . $path), true, 512, JSON_THROW_ON_ERROR));
    }

    /** Fixture JSON with the bridge's tagged values decoded: Uint8Array to a byte string, Date to DateTimeImmutable. */
    public static function decodeTagged(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }
        if (($value['$type'] ?? null) === 'Uint8Array') {
            return self::fromB64u($value['base64url']);
        }
        if (($value['$type'] ?? null) === 'Date') {
            return new \DateTimeImmutable($value['iso']);
        }
        if (($value['$type'] ?? null) === 'Record') {
            return self::decodeTagged($value['value']);
        }
        return array_map(self::decodeTagged(...), $value);
    }

    public static function b64u(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function fromB64u(string $text): string
    {
        $bytes = base64_decode(strtr($text, '-_', '+/') . str_repeat('=', (4 - strlen($text) % 4) % 4), true);
        if ($bytes === false) {
            throw new \InvalidArgumentException("not base64url: $text");
        }
        return $bytes;
    }

    /** U32BE(length) || bytes */
    public static function lp(string $bytes): string
    {
        return pack('N', strlen($bytes)) . $bytes;
    }

    /** content-protection 3.2: LP(renderId) || LP(contentName). */
    public static function contentAad(string $renderId, string $contentName): string
    {
        return self::lp($renderId) . self::lp($contentName);
    }

    /** content-protection 4.1. */
    public static function wrapNonce(string $renderId, string $contentName, string $accessGroup, string $t): string
    {
        $context = 'dca-derivation-content-key-wrap-nonce' . "\x00" . self::fromB64u($renderId)
            . self::lp($contentName) . self::lp($accessGroup) . self::lp($t) . self::lp('');
        return substr(hash('sha256', $context, true), 0, 12);
    }

    /** sealed-key-envelopes 3.1. */
    public static function contentBind(string $renderId, string $contentName): string
    {
        return "dca-bind-key-envelope|c|$renderId|$contentName";
    }

    public static function periodBind(string $renderId, string $accessGroup, string $t): string
    {
        return "dca-bind-key-envelope|p|$renderId|$accessGroup|$t";
    }

    public static function aesGcmEncrypt(string $key, string $nonce, string $plaintext, string $aad = ''): string
    {
        $tag = '';
        $cipher = strlen($key) === 16 ? 'aes-128-gcm' : 'aes-256-gcm';
        $out = openssl_encrypt($plaintext, $cipher, $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16);
        if ($out === false) {
            throw new \RuntimeException('AES-GCM encrypt failed');
        }
        return $out . $tag;
    }

    public static function aesGcmDecrypt(string $key, string $nonce, string $sealed, string $aad = ''): string
    {
        $cipher = strlen($key) === 16 ? 'aes-128-gcm' : 'aes-256-gcm';
        $out = openssl_decrypt(substr($sealed, 0, -16), $cipher, $key, OPENSSL_RAW_DATA, $nonce, substr($sealed, -16), $aad);
        if ($out === false) {
            throw new \RuntimeException('AES-GCM tag did not verify');
        }
        return $out;
    }

    /** Open one sealed item: AES-128-GCM, zero nonce, content AAD. */
    public static function openContent(string $contentKey, string $renderId, string $contentName, string $sealed): string
    {
        if (strlen($contentKey) !== 16) {
            throw new \RuntimeException('contentKey is not 16 bytes');
        }
        return self::aesGcmDecrypt($contentKey, str_repeat("\x00", 12), self::fromB64u($sealed), self::contentAad($renderId, $contentName));
    }

    /** Unwrap a period-key wrap entry: derived nonce, no AAD. */
    public static function unwrapContentKey(string $periodKey, string $renderId, string $contentName, string $accessGroup, string $t, string $wrapped): string
    {
        return self::aesGcmDecrypt($periodKey, self::wrapNonce($renderId, $contentName, $accessGroup, $t), self::fromB64u($wrapped));
    }

    /** sealed-key-envelopes 4: 65-byte point, then AES-256-GCM under the raw x-coordinate, zero nonce, BIND as AAD. */
    public static function openEcdhEnvelope(string $envelope, string $bind, \OpenSSLAsymmetricKey|string $privateKey): string
    {
        $bytes = self::fromB64u($envelope);
        if (strlen($bytes) !== 97 || $bytes[0] !== "\x04") {
            throw new \RuntimeException('ECDH envelope is not 97 bytes with an uncompressed point');
        }
        $shared = openssl_pkey_derive(self::rawPointToPublicKey(substr($bytes, 0, 65)), $privateKey, 32);
        if ($shared === false) {
            throw new \RuntimeException('ECDH derive failed');
        }
        $shared = str_pad($shared, 32, "\x00", STR_PAD_LEFT);
        return self::aesGcmDecrypt($shared, str_repeat("\x00", 12), substr($bytes, 65), $bind);
    }

    /** sealed-key-envelopes 5: OAEP-SHA-256 plaintext BIND || key, compared whole. */
    public static function openRsaEnvelope(string $envelope, string $bind, \OpenSSLAsymmetricKey|string $privateKey): string
    {
        $raw = '';
        if (!openssl_private_decrypt(self::fromB64u($envelope), $raw, $privateKey, OPENSSL_NO_PADDING)) {
            throw new \RuntimeException('RSA raw decrypt failed');
        }
        $plain = self::oaepDecode($raw);
        if (strlen($plain) !== strlen($bind) + 16 || substr($plain, 0, -16) !== $bind) {
            throw new \RuntimeException("RSA envelope does not carry BIND $bind");
        }
        return substr($plain, -16);
    }

    /** EME-OAEP decode, SHA-256, MGF1-SHA-256, empty label (RFC 8017 7.1.2). */
    public static function oaepDecode(string $em): string
    {
        $k = strlen($em);
        $mgf1 = static function (string $seed, int $length): string {
            $out = '';
            for ($c = 0; strlen($out) < $length; $c++) {
                $out .= hash('sha256', $seed . pack('N', $c), true);
            }
            return substr($out, 0, $length);
        };
        $maskedSeed = substr($em, 1, 32);
        $maskedDb = substr($em, 33);
        $seed = $maskedSeed ^ $mgf1($maskedDb, 32);
        $db = $maskedDb ^ $mgf1($seed, $k - 33);
        if ($em[0] !== "\x00" || substr($db, 0, 32) !== hash('sha256', '', true)) {
            throw new \RuntimeException('OAEP padding check failed');
        }
        $rest = substr($db, 32);
        $one = strpos($rest, "\x01");
        if ($one === false || trim(substr($rest, 0, $one), "\x00") !== '') {
            throw new \RuntimeException('OAEP padding check failed');
        }
        return substr($rest, $one + 1);
    }

    /** chain-keys 6.4: ROOT_INFO (1), STEP_INFO (2) or LEAF_INFO (3). */
    public static function chainInfo(int $domain, string $accessGroup, int $chainsPerDay, int $periodMinutes, int $windowStart, int $position): string
    {
        $id = 'dca-construction-chain-keys';
        return chr($domain) . pack('n', strlen($id)) . $id . pack('n', strlen($accessGroup)) . $accessGroup
            . pack('nnNn', $chainsPerDay, $periodMinutes, $windowStart, $position);
    }

    /** HKDF-SHA-256, empty salt, 16 octets (chain-keys 6.3). */
    public static function hkdf16(string $ikm, string $info): string
    {
        return hash_hkdf('sha256', $ikm, 16, $info, '');
    }

    /** Minutes since 1970-01-01T00:00Z of a YYMMDDTHHMM label. */
    public static function labelMinutes(string $t): int
    {
        $at = \DateTimeImmutable::createFromFormat('!ymd\THi', $t, new \DateTimeZone('UTC'));
        if ($at === false) {
            throw new \InvalidArgumentException("not a label: $t");
        }
        return intdiv($at->getTimestamp(), 60);
    }

    /** periodKey[t] = Leaf(Step*(Root(secret)), position(t)), chain-keys 6.1. */
    public static function canonicalPeriodKey(string $secret, string $accessGroup, int $chainsPerDay, int $periodMinutes, string $t): string
    {
        $windowMinutes = intdiv(1440, $chainsPerDay);
        $positions = intdiv($windowMinutes, $periodMinutes);
        $minutes = self::labelMinutes($t);
        $windowStart = intdiv($minutes, $windowMinutes) * $windowMinutes;
        $position = intdiv($minutes - $windowStart, $periodMinutes);
        $info = static fn (int $domain, int $at): string => self::chainInfo($domain, $accessGroup, $chainsPerDay, $periodMinutes, $windowStart, $at);
        $chainKey = self::hkdf16($secret, $info(1, $positions - 1));
        for ($at = $positions - 2; $at >= $position; $at--) {
            $chainKey = self::hkdf16($chainKey, $info(2, $at));
        }
        return self::hkdf16($chainKey, $info(3, $position));
    }

    /** @return array{header: array<string,mixed>, payload: array<string,mixed>, signingInput: string, signature: string} */
    public static function decodeJwt(string $token): array
    {
        [$h, $p, $s] = explode('.', $token);
        return [
            'header' => json_decode(self::fromB64u($h), true, 512, JSON_THROW_ON_ERROR),
            'payload' => json_decode(self::fromB64u($p), true, 512, JSON_THROW_ON_ERROR),
            'signingInput' => "$h.$p",
            'signature' => self::fromB64u($s),
        ];
    }

    /** ES256: a 64-byte r || s signature, checked through DER with openssl_verify. */
    public static function verifyEs256(string $signingInput, string $signature, string $publicKeyPem): bool
    {
        if (strlen($signature) !== 64) {
            return false;
        }
        return openssl_verify($signingInput, self::p1363ToDer($signature), $publicKeyPem, OPENSSL_ALGO_SHA256) === 1;
    }

    /** The DER form openssl_verify takes, of a 64-byte r || s signature. */
    public static function p1363ToDer(string $signature): string
    {
        $body = self::derInteger(substr($signature, 0, 32)) . self::derInteger(substr($signature, 32));
        return "\x30" . self::derLength(strlen($body)) . $body;
    }

    /** A random source that answers each draw with the next bytes of the stream. */
    public static function streamRandom(string $stream, int &$consumed): \Closure
    {
        $consumed = 0;
        return static function (int $n) use ($stream, &$consumed): string {
            if ($consumed + $n > strlen($stream)) {
                throw new \RuntimeException('the render drew past the end of the stream');
            }
            $out = substr($stream, $consumed, $n);
            $consumed += $n;
            return $out;
        };
    }

    public static function rawPointToPublicKey(string $raw): \OpenSSLAsymmetricKey
    {
        $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $raw;
        $key = openssl_pkey_get_public(self::pem('PUBLIC KEY', $der));
        if ($key === false) {
            throw new \RuntimeException('not a P-256 point');
        }
        return $key;
    }

    /** A SEC1 `EC PRIVATE KEY` PEM (RFC 5915) for a P-256 key, from its raw d, x and y. */
    public static function ecPrivateSec1Pem(string $d, string $x, string $y): string
    {
        $point = "\x04" . str_pad($x, 32, "\x00", STR_PAD_LEFT) . str_pad($y, 32, "\x00", STR_PAD_LEFT);
        $der = "\x30\x77\x02\x01\x01\x04\x20" . str_pad($d, 32, "\x00", STR_PAD_LEFT)
            . "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00" . $point;
        return self::pem('EC PRIVATE KEY', $der);
    }

    /** @param array<string,string> $jwk */
    public static function ecPrivateJwkToKey(array $jwk): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_private(self::ecPrivateSec1Pem(self::fromB64u($jwk['d']), self::fromB64u($jwk['x']), self::fromB64u($jwk['y'])));
        if ($key === false) {
            throw new \RuntimeException('not a P-256 private JWK');
        }
        return $key;
    }

    /** @param array<string,string> $jwk */
    public static function ecPublicJwkToPem(array $jwk): string
    {
        $point = "\x04" . str_pad(self::fromB64u($jwk['x']), 32, "\x00", STR_PAD_LEFT) . str_pad(self::fromB64u($jwk['y']), 32, "\x00", STR_PAD_LEFT);
        return self::pem('PUBLIC KEY', hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $point);
    }

    /** @param array<string,string> $jwk */
    public static function rsaPrivateJwkToKey(array $jwk): \OpenSSLAsymmetricKey
    {
        $seq = self::derInteger("\x00");
        foreach (['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'] as $member) {
            $seq .= self::derInteger(self::fromB64u($jwk[$member]));
        }
        $key = openssl_pkey_get_private(self::pem('RSA PRIVATE KEY', "\x30" . self::derLength(strlen($seq)) . $seq));
        if ($key === false) {
            throw new \RuntimeException('not an RSA private JWK');
        }
        return $key;
    }

    /** @param array<string,string> $jwk */
    public static function rsaPublicJwkToPem(array $jwk): string
    {
        $rsa = self::derInteger(self::fromB64u($jwk['n'])) . self::derInteger(self::fromB64u($jwk['e']));
        $rsa = "\x30" . self::derLength(strlen($rsa)) . $rsa;
        $bits = "\x03" . self::derLength(strlen($rsa) + 1) . "\x00" . $rsa;
        $spki = hex2bin('300d06092a864886f70d0101010500') . $bits;
        return self::pem('PUBLIC KEY', "\x30" . self::derLength(strlen($spki)) . $spki);
    }

    public static function pem(string $label, string $der): string
    {
        return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
    }

    private static function derInteger(string $magnitude): string
    {
        $magnitude = ltrim($magnitude, "\x00");
        if ($magnitude === '' || (ord($magnitude[0]) & 0x80) !== 0) {
            $magnitude = "\x00" . $magnitude;
        }
        return "\x02" . self::derLength(strlen($magnitude)) . $magnitude;
    }

    private static function derLength(int $n): string
    {
        if ($n < 0x80) {
            return chr($n);
        }
        $octets = ltrim(pack('N', $n), "\x00");
        return chr(0x80 | strlen($octets)) . $octets;
    }
}
