<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\ContentItem;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\RenderOptions;
use Sesamy\Capsule\Publisher\RenderResult;
use Sesamy\Capsule\Publisher\Tests\Helpers\Keys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * Configuration and render input validation, mirroring
 * packages/capsule-server/src/__tests__/dca-v1-config.test.ts. Configuration
 * and key errors throw from the constructor; render input errors from render().
 */
final class PublisherConfigTest extends TestCase
{
    private const ORIGIN = 'https://www.acme-news.example';

    /** @var array{privatePem:string, publicPem:string} */
    private static array $signer;
    /** @var array{privatePem:string, publicPem:string} */
    private static array $issuer;

    public static function setUpBeforeClass(): void
    {
        self::$signer = Keys::generateEcdsaP256();
        self::$issuer = Keys::generateEcdhP256();
    }

    /** @param array<string, mixed> $overrides */
    private static function config(array $overrides = []): PublisherConfig
    {
        $values = $overrides + [
            'origin' => self::ORIGIN,
            'signingKeyPem' => self::$signer['privatePem'],
            'signingKid' => 'sign-1',
            'issuers' => [new IssuerConfig('sesamy', 'enc-1', self::$issuer['publicPem'])],
            'periodKeySecret' => Spec::b64u(str_repeat("\x01", 32)),
            'periodMinutes' => 60,
        ];
        return new PublisherConfig(...$values);
    }

    /** @param list<ContentItem>|null $items */
    private static function render(PublisherConfig $config, ?array $items = null, mixed $data = []): RenderResult
    {
        return (new Publisher($config))->render(new RenderOptions('article-123', $data, $items ?? [new ContentItem('bodytext', '<p>x</p>')]));
    }

    private static function assertRefused(string $pattern, \Closure $call, string $message = ''): void
    {
        try {
            $call();
        } catch (PublisherException $e) {
            self::assertMatchesRegularExpression($pattern, $e->getMessage(), $message);
            return;
        }
        self::fail("expected a refusal matching $pattern" . ($message === '' ? '' : " ($message)"));
    }

    public function testTheOriginMustBeTheCanonicalHttpsOrigin(): void
    {
        $refused = [
            '',
            'http://www.acme-news.example',
            'http://localhost:3000',
            'https://www.acme-news.example/',
            'https://www.acme-news.example/articles',
            'www.acme-news.example',
            'HTTPS://www.acme-news.example',
            'https://WWW.acme-news.example',
            'https://www.acme-news.example:443',
            'https://www.acme-news.example:0443',
            'https://www.acme-news.example.',
            'https://user@www.acme-news.example',
            'https://www.acme-news.example?x',
            'https://www.acme-news.example#x',
            'https://010.1.2.3',
            'https://www.acme-news.123',
        ];
        // The origin refusals of the upstream Sealer refusal record.
        $record = Spec::fixture('test-fixtures/dca-v1/fixtures/v1/reference/protocol-regressions/seal-factory-refusals.json');
        foreach ($record['cases'] as $case) {
            if (isset($case['set']['origin']) && !isset($case['set']['developmentHttpOrigin'])) {
                $refused[] = $case['set']['origin'];
            }
        }
        foreach ($refused as $origin) {
            self::assertRefused('/canonical https publisher context origin/', static fn () => new Publisher(self::config(['origin' => $origin])), $origin);
        }
        foreach (['https://www.acme-news.example', 'https://acme.example:8443', 'https://127.0.0.1', 'https://a_b.example'] as $origin) {
            self::assertInstanceOf(Publisher::class, new Publisher(self::config(['origin' => $origin])), $origin);
        }
    }

    public function testTheSigningKeyMustBeAnEs256PrivateKeyAndTheKidIsRequired(): void
    {
        $rsa = Keys::generateRsa();
        $p384 = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        openssl_pkey_export($p384, $p384Pem);
        foreach (
            [
                '',
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
                'not a pem',
                self::$signer['publicPem'],
                $rsa['privatePem'],
                $p384Pem,
            ] as $pem
        ) {
            self::assertRefused('/signingKeyPem is not an ES256/', static fn () => new Publisher(self::config(['signingKeyPem' => $pem])));
        }
        self::assertRefused('/signingKid is required/', static fn () => new Publisher(self::config(['signingKid' => ''])));
    }

    public function testKidAndKeyIdMustBeUtf8(): void
    {
        self::assertRefused('/signingKid is not valid UTF-8/', static fn () => new Publisher(self::config(['signingKid' => "sign-\xff"])));
        self::assertRefused(
            '/keyId is not valid UTF-8/',
            static fn () => new Publisher(self::config(['issuers' => [new IssuerConfig('sesamy', "enc-\xc3", self::$issuer['publicPem'])]])),
        );
    }

    public function testASec1SigningKeyRendersAndVerifies(): void
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_private(self::$signer['privatePem']));
        $sec1 = Spec::ecPrivateSec1Pem($details['ec']['d'], $details['ec']['x'], $details['ec']['y']);
        self::assertStringStartsWith('-----BEGIN EC PRIVATE KEY-----', $sec1);
        $result = self::render(self::config(['signingKeyPem' => $sec1]));
        $jwt = Spec::decodeJwt($result->dcaData['resourceJWT']);
        self::assertSame('sign-1', $jwt['header']['kid']);
        self::assertTrue(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], self::$signer['publicPem']));
    }

    public function testPeriodMinutesMustDivideOneUtcDay(): void
    {
        foreach ([0, -60, 7, 1441] as $periodMinutes) {
            self::assertRefused(
                '/periodMinutes is a positive divisor of 1440/',
                static fn () => new Publisher(self::config(['periodMinutes' => $periodMinutes])),
                (string) $periodMinutes,
            );
            self::assertRefused(
                '/period length must/',
                static fn () => new Publisher(self::config(['periodMinutes' => $periodMinutes, 'periodKeySecret' => null])),
                (string) $periodMinutes,
            );
        }
        foreach ([5, 15, 30, 60, 120, 1440] as $periodMinutes) {
            self::assertInstanceOf(Publisher::class, new Publisher(self::config(['periodMinutes' => $periodMinutes])));
        }
    }

    public function testAPeriodShorterThanFiveMinutesIsRefusedByTheCanonicalConstruction(): void
    {
        self::assertRefused('/288 positions/', static fn () => new Publisher(self::config(['periodMinutes' => 4])));
        self::assertInstanceOf(Publisher::class, new Publisher(self::config(['periodMinutes' => 4, 'periodKeySecret' => null])));
    }

    public function testPeriodKeySecretMustDecodeToExactly32Bytes(): void
    {
        foreach ([16, 31, 33] as $length) {
            self::assertRefused(
                "/periodKeySecret must decode to exactly 32 bytes, got $length/",
                static fn () => new Publisher(self::config(['periodKeySecret' => Spec::b64u(str_repeat("\x00", $length))])),
            );
        }
        self::assertRefused('/base64 or base64url/', static fn () => new Publisher(self::config(['periodKeySecret' => ''])));
        self::assertRefused('/base64 or base64url/', static fn () => new Publisher(self::config(['periodKeySecret' => 'not a secret!'])));
    }

    public function testIssuersMustBeListedEachWithANameAKeyIdAndASupportedKey(): void
    {
        $p384 = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        $p384Public = openssl_pkey_get_details($p384)['key'];
        $rsa1024 = Keys::generateRsa(1024);
        $rsa2048 = Keys::generateRsa(2048);
        $withIssuer = static fn (array $fields): PublisherConfig => self::config([
            'issuers' => [new IssuerConfig(...($fields + ['issuerName' => 'sesamy', 'keyId' => 'k', 'publicKeyPem' => self::$issuer['publicPem']]))],
        ]);

        self::assertRefused('/at least one issuer/', static fn () => new Publisher(self::config(['issuers' => []])));
        self::assertRefused('/keyId/', static fn () => new Publisher($withIssuer(['keyId' => ''])));
        self::assertRefused('/issuerName/', static fn () => new Publisher($withIssuer(['issuerName' => 'Not A Name'])));
        self::assertRefused('/configured more than once/', static fn () => new Publisher(self::config([
            'issuers' => [
                new IssuerConfig('sesamy', 'k1', self::$issuer['publicPem']),
                new IssuerConfig('sesamy', 'k2', self::$issuer['publicPem']),
            ],
        ])));
        foreach (
            [
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
                $p384Public,
                self::$signer['privatePem'],
                '',
            ] as $publicKeyPem
        ) {
            self::assertRefused(
                '/publicKeyPem is not an ECDH P-256 or RSA SPKI public key/',
                static fn () => new Publisher($withIssuer(['publicKeyPem' => $publicKeyPem])),
            );
        }
        self::assertRefused('/invalid issuer request limit maxEntries/', static fn () => new Publisher($withIssuer(['limits' => ['maxEntries' => 0]])));
        self::assertRefused('/invalid issuer request limit maxItems/', static fn () => new Publisher($withIssuer(['limits' => ['maxItems' => 20]])));
        // RSA below 2048 bits is refused when the first key is sealed to it.
        $narrow = new Publisher($withIssuer(['publicKeyPem' => $rsa1024['publicPem']]));
        self::assertRefused('/2048/', static fn () => $narrow->render(new RenderOptions('article-123', [], [new ContentItem('bodytext', '<p>x</p>')])));
        self::assertInstanceOf(RenderResult::class, self::render($withIssuer(['publicKeyPem' => $rsa2048['publicPem']])));
    }

    public function testAccessGroupsWithoutAPeriodKeySecretAreRefused(): void
    {
        self::assertRefused(
            '/names accessGroups, and this publisher holds no periodKeySupply/',
            static fn () => self::render(self::config(['periodKeySecret' => null]), [new ContentItem('bodytext', '<p>x</p>', accessGroups: ['premium'])]),
        );
        self::assertInstanceOf(RenderResult::class, self::render(self::config(['periodKeySecret' => null]), [new ContentItem('bodytext', '<p>x</p>', accessGroups: [])]));
    }

    public function testDataMustBeAPlainJsonObject(): void
    {
        foreach (
            [
                'a list' => ['x'],
                'NaN' => ['bad' => NAN],
                'INF' => ['bad' => INF],
                'a closure' => ['bad' => static fn () => 1],
                'a date' => ['at' => new \DateTimeImmutable()],
                'invalid UTF-8' => ['bad' => "\xff"],
                'an invalid UTF-8 key' => ["\xff" => 1],
            ] as $label => $data
        ) {
            self::assertRefused('/resource data is a non-array plain JSON object/', static fn () => self::render(self::config(), null, $data), $label);
        }
        $empty = self::render(self::config(), null, new \stdClass());
        self::assertSame('{}', json_encode($empty->dcaData['resource']['data']));
        self::assertSame('{}', json_encode(self::render(self::config(), null, [])->dcaData['resource']['data']));
    }

    public function testTheSesamyDataMembersAreCheckedWhenPresent(): void
    {
        foreach (['sid:acme-plus-monthly', [''], [1], [null], ['a' => 'b'], new \stdClass(), null] as $entitlementScopes) {
            self::assertRefused(
                '/data.entitlementScopes must be a list of non-empty strings/',
                static fn () => self::render(self::config(), null, ['entitlementScopes' => $entitlementScopes]),
            );
        }
        foreach (['paywallUrl', 'resourceUrl'] as $member) {
            foreach (
                [
                    '/subscribe', 'http://www.acme-news.example/subscribe', 'acme', 1, ['https://x.example'], 'https://', 'https:// x',
                    'https://a<b', 'https://x:99999', 'https://user@', 'https://%zz', 'https://[::1',
                    'https://www.acme-news.example/a b', "https://www.acme-news.example/a\tb", "https://www.acme-news.example/\x7f",
                    'https://user:pw@www.acme-news.example/', 'https://www.acme-news.example\\evil.example/',
                ] as $value
            ) {
                self::assertRefused(
                    "/data.$member must be an absolute https URL/",
                    static fn () => self::render(self::config(), null, [$member => $value]),
                    $member . '=' . json_encode($value),
                );
            }
        }
        foreach (
            [
                'https://www.acme-news.example/articles/article-123?ref=home&x=%C3%A5#top',
                'https://www.acme-news.example:8443/subscribe?plan=plus',
                'HTTPS://www.acme-news.example',
                "https://www.acme-news.example/sv/fr\u{e5}gor",
            ] as $url
        ) {
            self::assertSame($url, self::render(self::config(), null, ['paywallUrl' => $url, 'resourceUrl' => $url])->dcaData['resource']['data']->resourceUrl);
        }
        $section = new \stdClass();
        $section->name = 'politics';
        $data = [
            'entitlementScopes' => [],
            'paywallUrl' => 'https://www.acme-news.example/subscribe',
            'resourceUrl' => 'https://www.acme-news.example/articles/article-123',
            'section' => $section,
            'tags' => [],
        ];
        $result = self::render(self::config(), null, $data);
        self::assertSame(json_encode($data), json_encode($result->dcaData['resource']['data']));
    }

    public function testItemNamesAndGroupsFollowTheIdentifierGrammar(): void
    {
        self::assertRefused('/contentName "1body" is not/', static fn () => self::render(self::config(), [new ContentItem('1body', 'x')]));
        self::assertRefused('/contentName "a|b" is not/', static fn () => self::render(self::config(), [new ContentItem('a|b', 'x')]));
        self::assertRefused('/at most 64 characters/', static fn () => self::render(self::config(), [new ContentItem(str_repeat('a', 65), 'x')]));
        self::assertRefused('/contentName/', static fn () => self::render(self::config(), [new ContentItem("body\n", 'x')]));
        self::assertRefused('/accessGroup "pre mium" is not/', static fn () => self::render(self::config(), [new ContentItem('body', 'x', accessGroups: ['pre mium'])]));
        self::assertRefused('/accessGroups are a list/', static fn () => self::render(self::config(), [new ContentItem('body', 'x', accessGroups: ['a' => 'premium'])]));
        self::assertRefused('/is already in this render/', static fn () => self::render(self::config(), [new ContentItem('body', 'x'), new ContentItem('body', 'y')]));
        self::assertRefused('/at least one content item/', static fn () => self::render(self::config(), []));
        self::assertRefused('/resourceId/', static fn () => (new Publisher(self::config()))->render(new RenderOptions('', [], [new ContentItem('body', 'x')])));
        self::assertRefused('/handling metadata/', static fn () => self::render(self::config(), [new ContentItem('body', 'x', "text/\xff")]));
        self::assertInstanceOf(RenderResult::class, (new Publisher(self::config()))->render(new RenderOptions('123|456 é', [], [new ContentItem('body', 'x')])));
    }

    public function testContentTypeDefaultsToTextHtmlAndPassesThrough(): void
    {
        $result = self::render(self::config(), [
            new ContentItem('scores', '{"score":"7-2"}', 'application/json'),
            new ContentItem('bodytext', '<p>x</p>'),
        ]);
        self::assertSame(['application/json', 'text/html'], array_column($result->dcaData['contentData'], 'contentType'));
    }

    public function testABase64SecretAndItsBase64urlSpellingDeriveTheSamePeriodKeys(): void
    {
        $bytes = '';
        for ($i = 0; $i < 32; $i++) {
            $bytes .= chr(250 - $i);
        }
        $base64 = base64_encode($bytes);
        self::assertMatchesRegularExpression('/[+\/=]/', $base64);
        $keysFor = function (string $secret): array {
            $result = self::render(self::config(['periodKeySecret' => $secret]), [new ContentItem('bodytext', '<p>x</p>', accessGroups: ['premium'])]);
            $renderId = $result->dcaData['resource']['renderId'];
            $keys = [];
            foreach ($result->dcaData['issuerData'][0]['sealed']['periodKeys'] as $entry) {
                $keys[$entry['period']] = bin2hex(Spec::openEcdhEnvelope(
                    $entry['key'],
                    Spec::periodBind($renderId, 'premium', $entry['period']),
                    self::$issuer['privatePem'],
                ));
            }
            return $keys;
        };
        $fromBase64 = $keysFor($base64);
        self::assertCount(2, $fromBase64);
        self::assertSame($fromBase64, $keysFor(Spec::b64u($bytes)));
    }
}
