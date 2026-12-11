<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\Crypto\EcdsaP256;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

final class EcdsaP256SignatureFormatTest extends TestCase
{
    public function testSignatureIsP1363AndVerifiesThroughOpenSsl(): void
    {
        $kp = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertNotFalse($kp);
        $publicPem = openssl_pkey_get_details($kp)['key'];

        $p1363 = EcdsaP256::sign('test message', $kp);
        self::assertSame(64, strlen($p1363), 'P1363 sig must be exactly 64 bytes');
        self::assertTrue(Spec::verifyEs256('test message', $p1363, $publicPem));
        self::assertFalse(Spec::verifyEs256('another message', $p1363, $publicPem));
    }

    public function testDerToP1363KeepsFullWidthIntegers(): void
    {
        // High-bit r and s, which DER prefixes with 0x00.
        $p1363 = hex2bin('80112233445566778899aabbccddeeff00112233445566778899aabbccddeeff')
            . hex2bin('ff112233445566778899aabbccddeeff00112233445566778899aabbccddee01');
        self::assertSame(bin2hex($p1363), bin2hex(EcdsaP256::derToP1363(Spec::p1363ToDer($p1363))));
    }

    public function testDerWithShortIntegersIsLeftPadded(): void
    {
        $p1363 = str_repeat("\x00", 30) . "\x12\x34" . str_repeat("\x00", 31) . "\xab";
        self::assertSame(bin2hex($p1363), bin2hex(EcdsaP256::derToP1363(Spec::p1363ToDer($p1363))));
    }
}
