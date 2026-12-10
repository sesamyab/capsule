<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\ContentItem;
use Sesamy\Capsule\Publisher\Dca\PeriodKeys;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\RenderOptions;
use Sesamy\Capsule\Publisher\TestSources;
use Sesamy\Capsule\Publisher\Tests\Helpers\Keys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * The period keys the publisher seals equal the static Sesamy vectors in
 * test-fixtures/sesamy/period-keys-v1.json, as
 * packages/capsule-server/src/__tests__/dca-v1-period-key-vectors.test.ts
 * asserts for the JS publisher. The file is never regenerated here.
 */
final class PeriodKeyVectorsTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $vectors;

    public static function setUpBeforeClass(): void
    {
        self::$vectors = Spec::fixture('test-fixtures/sesamy/period-keys-v1.json');
    }

    public function testTheFileIsTheConstructionThisPublisherUses(): void
    {
        self::assertSame('sesamy-period-keys-v1', self::$vectors['format']);
        self::assertSame('dca-construction-chain-keys', self::$vectors['construction']);
        self::assertSame(PeriodKeys::CHAINS_PER_DAY, self::$vectors['chainsPerDay']);
        self::assertCount(28, self::$vectors['cases']);
        $minutes = array_values(array_unique(array_column(self::$vectors['cases'], 'periodMinutes')));
        sort($minutes);
        self::assertSame([5, 15, 60, 1440], $minutes);
        self::assertContains(true, array_map(static fn (array $c): bool => str_starts_with($c['t'], '251024T0000'), self::$vectors['cases']));
    }

    public function testEveryCaseDerives(): void
    {
        $secret = Spec::fromB64u(self::$vectors['periodKeySecret']);
        foreach (self::$vectors['cases'] as $case) {
            $keys = new PeriodKeys($secret, $case['periodMinutes']);
            self::assertSame(
                $case['periodKey'],
                bin2hex($keys->periodKey($case['accessGroup'], $case['t'])),
                "{$case['periodMinutes']} {$case['accessGroup']} {$case['t']}",
            );
        }
    }

    /** @return iterable<string, array{int}> */
    public static function periodMinutes(): iterable
    {
        yield '60 minutes' => [60];
        yield '15 minutes' => [15];
        yield '5 minutes (288 positions)' => [5];
        yield '1440 minutes (one position)' => [1440];
    }

    /**
     * Render at the start of each case's period and open what the issuer is
     * sealed: every case is a period key the issuer receives.
     */
    #[DataProvider('periodMinutes')]
    public function testThePublisherSealsExactlyTheseKeys(int $periodMinutes): void
    {
        $cases = array_values(array_filter(self::$vectors['cases'], static fn (array $c): bool => $c['periodMinutes'] === $periodMinutes));
        $groups = array_values(array_unique(array_column($cases, 'accessGroup')));
        $labels = array_values(array_unique(array_column($cases, 't')));
        $signer = Keys::generateEcdsaP256();
        $issuer = Keys::generateEcdhP256();

        $seen = [];
        foreach ($labels as $t) {
            $at = (new \DateTimeImmutable('@' . Spec::labelMinutes($t) * 60))->setTimezone(new \DateTimeZone('UTC'));
            $publisher = new Publisher(
                new PublisherConfig(
                    origin: 'https://www.acme-news.example',
                    signingKeyPem: $signer['privatePem'],
                    signingKid: 'sign-1',
                    issuers: [new IssuerConfig('sesamy', 'enc-1', $issuer['publicPem'])],
                    periodKeySecret: self::$vectors['periodKeySecret'],
                    periodMinutes: $periodMinutes,
                ),
                new TestSources(static fn (): \DateTimeImmutable => $at),
            );
            $dcaData = $publisher->render(new RenderOptions('article-123', [], [
                new ContentItem('bodytext', '<p>x</p>', accessGroups: $groups),
            ]))->dcaData;
            $renderId = $dcaData['resource']['renderId'];
            foreach ($dcaData['issuerData'][0]['sealed']['periodKeys'] as $entry) {
                $key = Spec::openEcdhEnvelope(
                    $entry['key'],
                    Spec::periodBind($renderId, $entry['accessGroup'], $entry['period']),
                    $issuer['privatePem'],
                );
                $seen["{$entry['accessGroup']} {$entry['period']}"] = bin2hex($key);
            }
        }
        foreach ($cases as $case) {
            $coordinate = "{$case['accessGroup']} {$case['t']}";
            self::assertSame($case['periodKey'], $seen[$coordinate] ?? null, $coordinate);
        }
    }
}
