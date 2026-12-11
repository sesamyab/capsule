<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Crypto\Aes;
use Sesamy\Capsule\Publisher\Crypto\Encoding;

/**
 * Content sealing and period-key wrapping (docs/spec--content-protection.md).
 *
 * @internal
 */
final class ContentProtection
{
    private const WRAP_NONCE_LABEL = 'dca-derivation-content-key-wrap-nonce';

    /**
     * §3.2: content_aad = LP(renderId) || LP(contentName), where
     * LP(s) = U32BE(octet length of UTF8(s)) || UTF8(s).
     */
    public static function contentAad(string $renderId, string $contentName): string
    {
        return self::lp($renderId) . self::lp($contentName);
    }

    /**
     * §3.3: AES-128-GCM under the item's fresh content key, twelve zero nonce
     * octets, the §3.2 AAD, ciphertext || 16-octet tag.
     */
    public static function sealContent(string $contentKey, string $renderId, string $contentName, string $plaintext): string
    {
        return Aes::gcmEncrypt($plaintext, $contentKey, str_repeat("\x00", Aes::NONCE_BYTES), self::contentAad($renderId, $contentName));
    }

    /**
     * §4.1: the first 12 octets of SHA-256 over
     *   UTF8("dca-derivation-content-key-wrap-nonce") || 0x00 || RID
     *   || LPB(contentName) || LPB(accessGroup) || LPB(t) || LPB(wrap_aad)
     * RID is the 16 octets the renderId decodes to, unframed; wrap_aad is
     * empty for the base wrap.
     */
    public static function wrapNonce(string $renderId, string $contentName, string $accessGroup, string $t): string
    {
        $context = self::WRAP_NONCE_LABEL . "\x00"
            . Encoding::fromBase64Url($renderId)
            . self::lp($contentName)
            . self::lp($accessGroup)
            . self::lp($t)
            . self::lp('');
        return substr(hash('sha256', $context, true), 0, Aes::NONCE_BYTES);
    }

    /**
     * §4: AES-128-GCM under the period key for (accessGroup, t), the §4.1
     * nonce and no associated data; 32 octets out.
     */
    public static function wrapContentKey(
        string $periodKey,
        string $contentKey,
        string $renderId,
        string $contentName,
        string $accessGroup,
        string $t,
    ): string {
        return Aes::gcmEncrypt($contentKey, $periodKey, self::wrapNonce($renderId, $contentName, $accessGroup, $t));
    }

    private static function lp(string $octets): string
    {
        return pack('N', strlen($octets)) . $octets;
    }
}
