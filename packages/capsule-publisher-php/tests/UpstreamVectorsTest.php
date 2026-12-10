<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\Crypto\Aes;
use Sesamy\Capsule\Publisher\Crypto\EcdhP256;
use Sesamy\Capsule\Publisher\Crypto\Encoding;
use Sesamy\Capsule\Publisher\Dca\Bind;
use Sesamy\Capsule\Publisher\Dca\ContentProtection;
use Sesamy\Capsule\Publisher\Dca\KeySealing;
use Sesamy\Capsule\Publisher\Dca\Markup;
use Sesamy\Capsule\Publisher\Dca\PeriodKeys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * The upstream vectors (test-fixtures/dca-v1/vectors/v1/) that pin a
 * primitive the publisher uses, replayed through the publisher's own code:
 *
 * - profiles/dca-profile-chain-keys/chain-key-primitives.json: the chain-key
 *   context encoding and HKDF.
 * - experiments/bind-on-renderId-and-slot/bind-blobs.json: both BIND forms,
 *   the ECDH envelope re-sealed byte for byte from its fixed ephemeral keys,
 *   and the RSA-OAEP plaintext layout.
 * - baseline/ecdh-p256-envelope-open/open-ecdh-p256{,-leading-zero}.json and
 *   baseline/rsa-oaep-envelope-open/open-rsa-oaep.json: the BIND and the
 *   32-octet ECDH shared secret (leading zero kept) the seal side uses.
 *
 * - fixtures/v1/profiles/dca-profile-html-carrier/script-text/
 *   dangerous-script-spellings.json: the markup writer keeps the carriers
 *   inert (parsed by an HTML5 parser in interop/php-round-trip.test.ts).
 *
 * Plus the worked examples of docs/spec--content-protection.md §4.1 and
 * js/PORTING.md for the period-key wrap nonce.
 */
final class UpstreamVectorsTest extends TestCase
{
    private const DIR = 'test-fixtures/dca-v1/vectors/v1/';

    public function testWrapNonceWorkedExample(): void
    {
        $nonce = ContentProtection::wrapNonce('AAECAwQFBgcICQoLDA0ODw', 'bodytext', 'premium', '251023T1400');
        self::assertSame('5bc590cb902de4d359b2c28b', bin2hex($nonce));
    }

    public function testPeriodKeyWrapWorkedExample(): void
    {
        $wrapped = ContentProtection::wrapContentKey(
            str_repeat("\x03", 16),
            str_repeat("\x07", 16),
            'AAECAwQFBgcICQoLDA0ODw',
            'bodytext',
            'premium',
            '251023T1400',
        );
        self::assertSame('or3lLd47H4ELVxwMVP2fnSsMZlYpaOT2YFd1WXVZfBE', Encoding::toBase64Url($wrapped));
    }

    public function testChainKeyPrimitives(): void
    {
        $vectors = Spec::fixture(self::DIR . 'profiles/dca-profile-chain-keys/chain-key-primitives.json');
        $operations = $vectors['input']['operations'];
        $observations = $vectors['expected']['observations'];
        self::assertCount(11, $operations);
        foreach ($operations as $index => ['op' => $op, 'input' => $row]) {
            self::assertSame('hkdf-sha256', $op);
            $info = Spec::fromB64u($row['infoBase64url']);
            // The info is a §6.4 context; rebuild it from its fields with the publisher's encoder.
            $fields = unpack('Cdomain/nidLength', $info);
            $id = substr($info, 3, $fields['idLength']);
            $rest = substr($info, 3 + $fields['idLength']);
            $groupLength = unpack('n', $rest)[1];
            $group = substr($rest, 2, $groupLength);
            $tail = unpack('nchainsPerDay/nperiodMinutes/NwindowStart/nposition', substr($rest, 2 + $groupLength));
            self::assertSame('dca-construction-chain-keys', $id);
            self::assertSame(
                bin2hex($info),
                bin2hex(PeriodKeys::context($fields['domain'], $group, $tail['chainsPerDay'], $tail['periodMinutes'], $tail['windowStart'], $tail['position'])),
                "row $index",
            );
            $okm = hash_hkdf('sha256', Spec::fromB64u($row['ikmBase64url']), $row['length'], $info, '');
            self::assertSame($observations[$index]['okmBase64url'], Encoding::toBase64Url($okm), "row $index");
        }
        // Rows 3 and 11 are a Root and a Leaf of the chainsPerDay=1, periodMinutes=5 geometry.
        self::assertSame($operations[2]['input']['infoBase64url'], Encoding::toBase64Url(PeriodKeys::context(1, 'premium', 1, 5, 0x01bfe400, 287)));
        self::assertSame($operations[10]['input']['infoBase64url'], Encoding::toBase64Url(PeriodKeys::context(3, 'premium', 1, 5, 0x01bfe400, 287)));
    }

    public function testBindBlobs(): void
    {
        $vector = Spec::fixture(self::DIR . 'experiments/bind-on-renderId-and-slot/bind-blobs.json');
        $in = $vector['input'];
        $expected = $vector['expected'];
        $contentBind = Bind::content($in['renderId'], $in['contentName']);
        $periodBind = Bind::period($in['renderId'], $in['accessGroup'], $in['t']);
        self::assertSame($expected['bind']['content'], $contentBind);
        self::assertSame($expected['bind']['period'], $periodBind);

        // ECDH: re-sealed byte for byte from the fixed issuer and ephemeral keys.
        $issuerKey = openssl_pkey_get_public(Spec::ecPublicJwkToPem($in['ecdh']['issuer']['publicKeyJwk']));
        self::assertNotFalse($issuerKey);
        $contentKey = Spec::fromB64u($in['contentKeyBase64url']);
        $periodKey = Spec::fromB64u($in['periodKeyBase64url']);
        self::assertSame($expected['ecdh']['contentBlob'], KeySealing::seal(
            $contentKey,
            KeySealing::ECDH_P256,
            $issuerKey,
            0,
            $contentBind,
            Spec::ecPrivateJwkToKey($in['ecdh']['contentEphemeral']['privateKeyJwk']),
        ));
        self::assertSame($expected['ecdh']['periodBlob'], KeySealing::seal(
            $periodKey,
            KeySealing::ECDH_P256,
            $issuerKey,
            0,
            $periodBind,
            Spec::ecPrivateJwkToKey($in['ecdh']['periodEphemeral']['privateKeyJwk']),
        ));

        // RSA-OAEP: the plaintext is BIND || key, and a fresh seal opens to it.
        self::assertSame($expected['rsa']['plaintextBase64url'], Encoding::toBase64Url($contentBind . $contentKey));
        $rsaPrivate = Spec::rsaPrivateJwkToKey($in['rsa']['privateKeyJwk']);
        self::assertSame(
            Spec::fromB64u($expected['rsa']['plaintextBase64url']),
            Spec::oaepDecode(self::rawRsa(Spec::fromB64u($expected['rsa']['contentBlob']), $rsaPrivate)),
        );
        $rsaPublic = KeySealing::importIssuerKey('acme_fallback', Spec::rsaPublicJwkToPem($in['rsa']['publicKeyJwk']));
        $sealed = KeySealing::seal($contentKey, $rsaPublic['algorithm'], $rsaPublic['key'], $rsaPublic['modulusBits'], $contentBind);
        self::assertSame(342, strlen($sealed));
        self::assertSame(bin2hex($contentKey), bin2hex(Spec::openRsaEnvelope($sealed, $contentBind, $rsaPrivate)));
    }

    /** @return iterable<string, array{string}> */
    public static function ecdhOpenVectors(): iterable
    {
        yield 'open-ecdh-p256' => ['open-ecdh-p256'];
        yield 'open-ecdh-p256-leading-zero' => ['open-ecdh-p256-leading-zero'];
    }

    #[DataProvider('ecdhOpenVectors')]
    public function testEcdhEnvelopeOpenVector(string $name): void
    {
        $vector = Spec::fixture(self::DIR . "baseline/ecdh-p256-envelope-open/$name.json");
        $binding = $vector['input']['binding'];
        $bind = Bind::content($binding['renderId'], $binding['contentName']);
        self::assertSame($vector['expected']['bind'], $bind);

        // The agreement is symmetric, so the publisher's shared-secret code
        // run from the issuer side reaches the envelope's AES key.
        $blob = Spec::fromB64u($vector['expected']['blob']);
        $shared = EcdhP256::deriveSharedSecret(
            Spec::ecPrivateJwkToKey($vector['input']['recipientPrivateKeyJwk']),
            EcdhP256::importPublicKeyRaw(substr($blob, 0, 65)),
        );
        self::assertSame(32, strlen($shared));
        if ($name === 'open-ecdh-p256-leading-zero') {
            self::assertSame("\x00", $shared[0]);
        }
        $opened = Aes::gcmDecrypt(substr($blob, 65), $shared, str_repeat("\x00", 12), $bind, 32);
        self::assertSame($vector['input']['contentKeyBase64url'], Encoding::toBase64Url($opened));
    }

    public function testRsaOaepEnvelopeOpenVector(): void
    {
        $vector = Spec::fixture(self::DIR . 'baseline/rsa-oaep-envelope-open/open-rsa-oaep.json');
        $binding = $vector['input']['binding'];
        $bind = Bind::content($binding['renderId'], $binding['contentName']);
        self::assertSame($vector['expected']['bind'], $bind);
        $opened = Spec::openRsaEnvelope($vector['expected']['blob'], $bind, Spec::rsaPrivateJwkToKey($vector['input']['rsa']['privateKeyJwk']));
        self::assertSame($vector['input']['contentKeyBase64url'], Encoding::toBase64Url($opened));
    }

    public function testTheMarkupWriterKeepsDangerousScriptSpellingsInert(): void
    {
        $case = json_decode(
            (string) file_get_contents(Spec::REPO_ROOT . '/test-fixtures/dca-v1/fixtures/v1/profiles/dca-profile-html-carrier/script-text/dangerous-script-spellings.json'),
            false,
            512,
            JSON_THROW_ON_ERROR,
        );
        $dcaData = (array) $case->input->dcaData;
        $sealed = [];
        foreach ($case->input->sealedContent as $record) {
            $sealed[$record->contentName] = $record->content;
        }
        $markup = Markup::write($dcaData, $sealed);
        self::assertSame(2, substr_count(strtolower($markup), '</script'));
        self::assertStringNotContainsString('<!--', $markup);
        preg_match_all('/<script type="application\/json" class="([^"]+)">(.*?)<\/script>/s', $markup, $scripts, PREG_SET_ORDER);
        self::assertSame(['dca-data', 'dca-sealed-content'], array_column($scripts, 1));
        self::assertEquals($case->input->dcaData, json_decode($scripts[0][2], false, 512, JSON_THROW_ON_ERROR));
        self::assertEquals($case->input->sealedContent, json_decode($scripts[1][2], false, 512, JSON_THROW_ON_ERROR));
    }

    private static function rawRsa(string $ciphertext, \OpenSSLAsymmetricKey $privateKey): string
    {
        $raw = '';
        self::assertTrue(openssl_private_decrypt($ciphertext, $raw, $privateKey, OPENSSL_NO_PADDING));
        return $raw;
    }
}
