<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\ContentItem;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\RenderOptions;
use Sesamy\Capsule\Publisher\RenderResult;
use Sesamy\Capsule\Publisher\TestSources;
use Sesamy\Capsule\Publisher\Tests\Helpers\Keys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * render() end to end, mirroring
 * packages/capsule-server/src/__tests__/dca-v1-publisher.test.ts: every
 * envelope is opened and every item decrypted with the independent Spec
 * helper. The JS reference issuer and client open PHP pages in
 * interop/php-round-trip.test.ts.
 */
final class PublisherRenderTest extends TestCase
{
    private const ORIGIN = 'https://www.acme-news.example';
    private const KID = 'sign-2026-12';
    private const NOW = '2025-10-23T14:20:00.000Z';
    private const BODY = '<p>The council voted 7-2 to rezone the harbour.</p>';
    private const SIDEBAR = '<p>The harbour plan goes to a second reading.</p>';
    private const FACTBOX = '<p>Votes: 7 for, 2 against.</p>';

    /** @var array{privatePem:string, publicPem:string} */
    private static array $signer;
    /** @var array<string, array{algorithm: string, privatePem: string, publicPem: string, keyId: string}> */
    private static array $issuers;

    public static function setUpBeforeClass(): void
    {
        self::$signer = Keys::generateEcdsaP256();
        $ecdh = Keys::generateEcdhP256();
        $rsa = Keys::generateRsa();
        self::$issuers = [
            'sesamy' => ['algorithm' => 'ecdh-p256', 'keyId' => 'enc-ecdh'] + $ecdh,
            'acme_fallback' => ['algorithm' => 'rsa-oaep', 'keyId' => 'enc-rsa'] + $rsa,
        ];
    }

    private static function secret(int $byte = 0x2a): string
    {
        return str_repeat(chr($byte), 32);
    }

    /** @param array<string, mixed> $overrides */
    private static function publisher(array $overrides = [], ?\DateTimeImmutable $now = null): Publisher
    {
        $values = $overrides + [
            'origin' => self::ORIGIN,
            'signingKeyPem' => self::$signer['privatePem'],
            'signingKid' => self::KID,
            'issuers' => [
                new IssuerConfig('sesamy', 'enc-ecdh', self::$issuers['sesamy']['publicPem']),
                new IssuerConfig('acme_fallback', 'enc-rsa', self::$issuers['acme_fallback']['publicPem']),
            ],
            'periodKeySecret' => Spec::b64u(self::secret()),
        ];
        $at = $now ?? new \DateTimeImmutable(self::NOW);
        return new Publisher(new PublisherConfig(...$values), new TestSources(static fn (): \DateTimeImmutable => $at));
    }

    /** @return array<string, mixed> */
    private static function data(): array
    {
        $section = new \stdClass();
        $section->name = 'politics';
        $section->tags = ['harbour'];
        $section->weight = 1.5;
        $section->live = false;
        $section->editor = null;
        return [
            'entitlementScopes' => ['sid:acme-plus-monthly'],
            'paywallUrl' => 'https://www.acme-news.example/subscribe',
            'resourceUrl' => 'https://www.acme-news.example/articles/article-123',
            'section' => $section,
        ];
    }

    /** @param list<ContentItem>|null $items */
    private static function input(?array $items = null): RenderOptions
    {
        return new RenderOptions('article-123', self::data(), $items ?? [
            new ContentItem('bodytext', self::BODY, accessGroups: ['premium']),
            new ContentItem('sidebar', self::SIDEBAR),
        ]);
    }

    /**
     * What one issuer opens from its block: content keys by name, period keys
     * by "group t".
     *
     * @param array<string, mixed> $dcaData
     * @return array{contentKeys: array<string, string>, periodKeys: array<string, string>}
     */
    private static function open(array $dcaData, string $issuerName, ?string $privatePem = null): array
    {
        $issuer = self::$issuers[$issuerName];
        $privatePem ??= $issuer['privatePem'];
        $renderId = $dcaData['resource']['renderId'];
        $block = null;
        foreach ($dcaData['issuerData'] as $candidate) {
            if ($candidate['issuerName'] === $issuerName) {
                $block = $candidate;
            }
        }
        self::assertNotNull($block, "no issuer block for $issuerName");
        self::assertSame($issuer['keyId'], $block['keyId']);
        $openOne = static fn (string $envelope, string $bind): string => $issuer['algorithm'] === 'rsa-oaep'
            ? Spec::openRsaEnvelope($envelope, $bind, $privatePem)
            : Spec::openEcdhEnvelope($envelope, $bind, $privatePem);
        $opened = ['contentKeys' => [], 'periodKeys' => []];
        foreach ($block['sealed']['contentKeys'] ?? [] as $entry) {
            $opened['contentKeys'][$entry['contentName']] = $openOne($entry['key'], Spec::contentBind($renderId, $entry['contentName']));
        }
        foreach ($block['sealed']['periodKeys'] ?? [] as $entry) {
            $opened['periodKeys']["{$entry['accessGroup']} {$entry['period']}"] = $openOne(
                $entry['key'],
                Spec::periodBind($renderId, $entry['accessGroup'], $entry['period']),
            );
        }
        return $opened;
    }

    /** @return iterable<string, array{string}> */
    public static function issuerNames(): iterable
    {
        yield 'sesamy (ecdh-p256)' => ['sesamy'];
        yield 'acme_fallback (rsa-oaep)' => ['acme_fallback'];
    }

    #[DataProvider('issuerNames')]
    public function testContentKeyAndPeriodKeyRoutesDecryptIndependently(string $issuerName): void
    {
        $result = self::publisher()->render(self::input());
        $dcaData = $result->dcaData;
        $renderId = $dcaData['resource']['renderId'];
        $opened = self::open($dcaData, $issuerName);

        self::assertSame(['bodytext', 'sidebar'], array_keys($opened['contentKeys']));
        self::assertSame(['premium 251023T1400', 'premium 251023T1500'], array_keys($opened['periodKeys']));
        self::assertSame(self::BODY, Spec::openContent($opened['contentKeys']['bodytext'], $renderId, 'bodytext', $result->sealedContent['bodytext']));
        self::assertSame(self::SIDEBAR, Spec::openContent($opened['contentKeys']['sidebar'], $renderId, 'sidebar', $result->sealedContent['sidebar']));

        $record = $dcaData['contentData'][0];
        self::assertSame(
            array_keys($opened['periodKeys']),
            array_map(static fn (array $e): string => "{$e['accessGroup']} {$e['period']}", $record['keys']),
        );
        foreach ($record['keys'] as $entry) {
            $contentKey = Spec::unwrapContentKey(
                $opened['periodKeys']["{$entry['accessGroup']} {$entry['period']}"],
                $renderId,
                'bodytext',
                $entry['accessGroup'],
                $entry['period'],
                $entry['key'],
            );
            self::assertSame(self::BODY, Spec::openContent($contentKey, $renderId, 'bodytext', $result->sealedContent['bodytext']));
        }
        self::assertArrayNotHasKey('keys', $dcaData['contentData'][1]);
    }

    #[DataProvider('issuerNames')]
    public function testEveryGroupsPeriodKeysAreSealedToEveryIssuerAndOpenTheirItems(string $issuerName): void
    {
        $plaintexts = ['bodytext' => self::BODY, 'sidebar' => self::SIDEBAR, 'factbox' => self::FACTBOX];
        $result = self::publisher()->render(self::input([
            new ContentItem('bodytext', self::BODY, accessGroups: ['premium']),
            new ContentItem('sidebar', self::SIDEBAR, accessGroups: ['basic']),
            new ContentItem('factbox', self::FACTBOX, accessGroups: ['premium', 'basic']),
        ]));
        $coordinates = ['premium 251023T1400', 'premium 251023T1500', 'basic 251023T1400', 'basic 251023T1500'];
        foreach ($result->dcaData['issuerData'] as $block) {
            self::assertSame(
                $coordinates,
                array_map(static fn (array $e): string => "{$e['accessGroup']} {$e['period']}", $block['sealed']['periodKeys']),
            );
            self::assertSame(['bodytext', 'sidebar', 'factbox'], array_column($block['sealed']['contentKeys'], 'contentName'));
        }

        $opened = self::open($result->dcaData, $issuerName);
        $renderId = $result->dcaData['resource']['renderId'];
        $wrapGroups = [];
        foreach ($result->dcaData['contentData'] as $item) {
            foreach ($item['keys'] as $entry) {
                $wrapGroups[$item['contentName']][] = $entry['accessGroup'];
                $contentKey = Spec::unwrapContentKey(
                    $opened['periodKeys']["{$entry['accessGroup']} {$entry['period']}"],
                    $renderId,
                    $item['contentName'],
                    $entry['accessGroup'],
                    $entry['period'],
                    $entry['key'],
                );
                self::assertSame(
                    $plaintexts[$item['contentName']],
                    Spec::openContent($contentKey, $renderId, $item['contentName'], $result->sealedContent[$item['contentName']]),
                );
            }
        }
        self::assertSame([
            'bodytext' => ['premium', 'premium'],
            'sidebar' => ['basic', 'basic'],
            'factbox' => ['premium', 'premium', 'basic', 'basic'],
        ], $wrapGroups);
    }

    public function testTheOutputCarriesBaseMembersOnly(): void
    {
        $result = self::publisher()->render(self::input());
        $dcaData = $result->dcaData;
        self::assertSame(['version', 'resource', 'resourceJWT', 'contentData', 'issuerData'], array_keys($dcaData));
        self::assertSame('1', $dcaData['version']);
        foreach ($dcaData['issuerData'] as $block) {
            self::assertSame(['issuerName', 'sealed', 'keyId'], array_keys($block));
            self::assertSame(['contentKeys', 'periodKeys'], array_keys($block['sealed']));
            foreach ($block['sealed']['contentKeys'] as $entry) {
                self::assertSame(['contentName', 'key'], array_keys($entry));
            }
            foreach ($block['sealed']['periodKeys'] as $entry) {
                self::assertSame(['accessGroup', 'period', 'key'], array_keys($entry));
            }
        }
        self::assertSame(['contentName', 'contentType', 'keys'], array_keys($dcaData['contentData'][0]));
        self::assertSame(['contentName', 'contentType'], array_keys($dcaData['contentData'][1]));
        self::assertDoesNotMatchRegularExpression('/chainKeys|periodGeometry|unlockUrl|cutoff|"aad"|"nonce"/', json_encode($dcaData));

        $jwt = Spec::decodeJwt($dcaData['resourceJWT']);
        self::assertSame(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => self::KID], $jwt['header']);
        self::assertSame(['renderId', 'origin', 'issuedAt', 'resourceId', 'data'], array_keys($jwt['payload']));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $jwt['payload']['renderId']);
        self::assertSame(self::ORIGIN, $jwt['payload']['origin']);
        self::assertSame(self::NOW, $jwt['payload']['issuedAt']);
        self::assertSame('article-123', $jwt['payload']['resourceId']);
        self::assertSame(json_encode(self::data()), json_encode($jwt['payload']['data']));
        self::assertSame(json_encode($dcaData['resource']), json_encode($jwt['payload']));
        self::assertTrue(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], self::$signer['publicPem']));

        // The markup is the two inert JSON carriers, holding exactly the render.
        preg_match_all('/<script type="application\/json" class="([^"]+)">(.*?)<\/script>/s', $result->markup, $scripts, PREG_SET_ORDER);
        self::assertSame(['dca-data', 'dca-sealed-content'], array_column($scripts, 1));
        self::assertSame(json_encode($dcaData), json_encode(json_decode($scripts[0][2])));
        self::assertSame(
            array_map(static fn (string $name, string $content): array => ['contentName' => $name, 'content' => $content], array_keys($result->sealedContent), $result->sealedContent),
            json_decode($scripts[1][2], true),
        );
        // The reference writer's layout: one line for dca-data, the carrier JSON on its own line.
        self::assertMatchesRegularExpression(
            '/^<script type="application\/json" class="dca-data">\{"version":"1",[^\n]*\}<\/script>\n<script type="application\/json" class="dca-sealed-content">\n\[\{"contentName":"bodytext","content":"[^\n]*\}\]\n<\/script>\z/',
            $result->markup,
        );
    }

    public function testTheMarkupStaysInertWhateverTheDataSays(): void
    {
        $hostile = ['note' => "</script><script>alert(1)</script> </SCRIPT <!-- \u{e9} / \u{2028}"];
        $result = self::publisher()->render(new RenderOptions('article-123', $hostile, [new ContentItem('bodytext', self::BODY)]));
        self::assertSame(2, substr_count(strtolower($result->markup), '</script'));
        self::assertStringNotContainsString('<!--', $result->markup);
        self::assertStringContainsString("\\u003c/script><script>alert(1)\\u003c/script> \\u003c/SCRIPT \\u003c!-- \u{e9} / \u{2028}", $result->markup);
        preg_match('/class="dca-data">(.*?)<\/script>/s', $result->markup, $m);
        self::assertSame($hostile['note'], json_decode($m[1], true)['resource']['data']['note']);
    }

    public function testAnIssuerBlockPerConfiguredIssuerWithNoGroupOnThePage(): void
    {
        $dcaData = self::publisher(['periodKeySecret' => null])->render(self::input([new ContentItem('sidebar', self::SIDEBAR)]))->dcaData;
        self::assertSame(['sesamy', 'acme_fallback'], array_column($dcaData['issuerData'], 'issuerName'));
        foreach ($dcaData['issuerData'] as $block) {
            self::assertSame(['contentKeys'], array_keys($block['sealed']));
            self::assertSame(['sidebar'], array_column($block['sealed']['contentKeys'], 'contentName'));
        }
    }

    public function testWithTheDefaultLimits16EntriesRenderAnd17Refuse(): void
    {
        $items = static fn (int $count): array => array_map(static fn (int $i): ContentItem => new ContentItem("item$i", "<p>$i</p>"), range(0, $count - 1));
        $only = ['issuers' => [new IssuerConfig('sesamy', 'enc-ecdh', self::$issuers['sesamy']['publicPem'])]];
        $node = self::publisher($only);
        self::assertCount(16, $node->render(self::input($items(16)))->dcaData['issuerData'][0]['sealed']['contentKeys']);
        self::assertRefused('/exceeds maxEntries/', static fn () => $node->render(self::input($items(17))));
        // One item plus two period keys per group count too: 13 items and one grouped item is 16.
        $grouped = new ContentItem('bodytext', self::BODY, accessGroups: ['premium']);
        self::assertInstanceOf(RenderResult::class, $node->render(self::input([...$items(13), $grouped])));
        self::assertRefused('/exceeds maxEntries/', static fn () => $node->render(self::input([...$items(14), $grouped])));

        $raised = self::publisher(['issuers' => [new IssuerConfig('sesamy', 'enc-ecdh', self::$issuers['sesamy']['publicPem'], ['maxEntries' => 17])]]);
        self::assertCount(17, $raised->render(self::input($items(17)))->dcaData['issuerData'][0]['sealed']['contentKeys']);

        $perGroup = self::publisher(['issuers' => [new IssuerConfig('sesamy', 'enc-ecdh', self::$issuers['sesamy']['publicPem'], ['maxEntriesPerGroup' => 1])]]);
        self::assertRefused('/exceeds maxEntriesPerGroup/', static fn () => $perGroup->render(self::input()));
        $bytes = self::publisher(['issuers' => [new IssuerConfig('sesamy', 'enc-ecdh', self::$issuers['sesamy']['publicPem'], ['maxBodyBytes' => 1000])]]);
        self::assertRefused('/exceeds maxBodyBytes/', static fn () => $bytes->render(self::input()));
    }

    public function testHourlyPeriodKeysAreTheCanonicalConstruction(): void
    {
        $opened = self::open(self::publisher()->render(self::input())->dcaData, 'sesamy');
        foreach (['251023T1400', '251023T1500'] as $t) {
            self::assertSame(
                bin2hex(Spec::canonicalPeriodKey(self::secret(), 'premium', 1, 60, $t)),
                bin2hex($opened['periodKeys']["premium $t"]),
            );
        }
    }

    public function testPeriodMinutesFifteenLabelsAndKeysFollowThePeriod(): void
    {
        $opened = self::open(self::publisher(['periodMinutes' => 15])->render(self::input())->dcaData, 'sesamy');
        self::assertSame(['premium 251023T1415', 'premium 251023T1430'], array_keys($opened['periodKeys']));
        foreach (['251023T1415', '251023T1430'] as $t) {
            self::assertSame(
                bin2hex(Spec::canonicalPeriodKey(self::secret(), 'premium', 1, 15, $t)),
                bin2hex($opened['periodKeys']["premium $t"]),
            );
        }
    }

    public function testLabelsAreUtcWhateverTheClocksTimezoneAndCrossTheDay(): void
    {
        $stockholm = new \DateTimeImmutable('2025-10-24T01:20:00.123456', new \DateTimeZone('Europe/Stockholm'));
        $dcaData = self::publisher([], $stockholm)->render(self::input())->dcaData;
        self::assertSame('2025-10-23T23:20:00.123Z', $dcaData['resource']['issuedAt']);
        $opened = self::open($dcaData, 'sesamy');
        self::assertSame(['premium 251023T2300', 'premium 251024T0000'], array_keys($opened['periodKeys']));
        self::assertSame(
            bin2hex(Spec::canonicalPeriodKey(self::secret(), 'premium', 1, 60, '251024T0000')),
            bin2hex($opened['periodKeys']['premium 251024T0000']),
        );
    }

    public function testLabelsAndKeysIgnorePhpsDefaultTimezone(): void
    {
        $default = date_default_timezone_get();
        date_default_timezone_set('Pacific/Kiritimati');
        try {
            $dcaData = self::publisher()->render(self::input())->dcaData;
        } finally {
            date_default_timezone_set($default);
        }
        self::assertSame(self::NOW, $dcaData['resource']['issuedAt']);
        $opened = self::open($dcaData, 'sesamy');
        self::assertSame(['premium 251023T1400', 'premium 251023T1500'], array_keys($opened['periodKeys']));
        foreach (['251023T1400', '251023T1500'] as $t) {
            self::assertSame(
                bin2hex(Spec::canonicalPeriodKey(self::secret(), 'premium', 1, 60, $t)),
                bin2hex($opened['periodKeys']["premium $t"]),
            );
        }
    }

    public function testPeriodLabelsStayInsideTheProfileYears(): void
    {
        $late = self::publisher([], new \DateTimeImmutable('2099-12-31T23:30:00Z'));
        self::assertRefused('/within 2000 through 2099/', static fn () => $late->render(self::input()));
        $early = self::publisher([], new \DateTimeImmutable('1999-12-31T23:30:00Z'));
        self::assertRefused('/within 2000 through 2099/', static fn () => $early->render(self::input()));
        self::assertInstanceOf(RenderResult::class, $early->render(self::input([new ContentItem('sidebar', self::SIDEBAR)])));
    }

    public function testTheRsaIssuerGetsTheSamePeriodKeysAsTheEcdhIssuer(): void
    {
        $dcaData = self::publisher()->render(self::input())->dcaData;
        self::assertSame(
            array_map('bin2hex', self::open($dcaData, 'sesamy')['periodKeys']),
            array_map('bin2hex', self::open($dcaData, 'acme_fallback')['periodKeys']),
        );
    }

    public function testTwoNodesWithTheSameSecretDeriveIdenticalPeriodKeys(): void
    {
        $a = self::publisher()->render(self::input())->dcaData;
        $b = self::publisher()->render(self::input())->dcaData;
        self::assertNotSame($a['resource']['renderId'], $b['resource']['renderId']);
        self::assertSame(array_map('bin2hex', self::open($a, 'sesamy')['periodKeys']), array_map('bin2hex', self::open($b, 'sesamy')['periodKeys']));
    }

    public function testADifferentSecretGroupOrPeriodGivesDifferentPeriodKeys(): void
    {
        $keys = static fn (array $dcaData): array => array_values(array_map('bin2hex', self::open($dcaData, 'sesamy')['periodKeys']));
        $base = $keys(self::publisher()->render(self::input())->dcaData);
        $rotated = $keys(self::publisher(['periodKeySecret' => Spec::b64u(self::secret(0x2b))])->render(self::input())->dcaData);
        $basic = $keys(self::publisher()->render(self::input([new ContentItem('bodytext', self::BODY, accessGroups: ['basic'])]))->dcaData);
        foreach ([0, 1] as $i) {
            self::assertNotSame($base[$i], $rotated[$i]);
            self::assertNotSame($base[$i], $basic[$i]);
        }
        $nextHour = self::open(self::publisher([], new \DateTimeImmutable('2025-10-23T15:20:00Z'))->render(self::input())->dcaData, 'sesamy');
        self::assertSame(['premium 251023T1500', 'premium 251023T1600'], array_keys($nextHour['periodKeys']));
        self::assertSame($base[1], bin2hex($nextHour['periodKeys']['premium 251023T1500']));
    }

    public function testEveryRenderDrawsAFreshRenderIdAndFreshContentKeys(): void
    {
        $node = self::publisher();
        $first = $node->render(self::input())->dcaData;
        $second = $node->render(self::input())->dcaData;
        self::assertNotSame($first['resource']['renderId'], $second['resource']['renderId']);
        $a = self::open($first, 'sesamy')['contentKeys'];
        $b = self::open($second, 'sesamy')['contentKeys'];
        self::assertNotSame($a['bodytext'], $b['bodytext']);
        self::assertNotSame($a['sidebar'], $b['sidebar']);
        self::assertNotSame($a['bodytext'], $a['sidebar']);
    }

    public function testAPageSealedForOneIssuerDoesNotOpenWithAnotherKey(): void
    {
        $dcaData = self::publisher()->render(self::input())->dcaData;
        $other = Keys::generateEcdhP256();
        $this->expectException(\RuntimeException::class);
        self::open($dcaData, 'sesamy', $other['privatePem']);
    }

    public function testAnEnvelopeDoesNotOpenAtAnotherCoordinate(): void
    {
        $dcaData = self::publisher()->render(self::input())->dcaData;
        $renderId = $dcaData['resource']['renderId'];
        $block = $dcaData['issuerData'][0];
        $this->expectException(\RuntimeException::class);
        Spec::openEcdhEnvelope($block['sealed']['contentKeys'][0]['key'], Spec::contentBind($renderId, 'sidebar'), self::$issuers['sesamy']['privatePem']);
    }

    private static function assertRefused(string $pattern, \Closure $call): void
    {
        try {
            $call();
        } catch (PublisherException $e) {
            self::assertMatchesRegularExpression($pattern, $e->getMessage());
            return;
        }
        self::fail("expected a refusal matching $pattern");
    }
}
