<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\ShareGrantOptions;
use Sesamy\Capsule\Publisher\TestSources;
use Sesamy\Capsule\Publisher\Tests\Helpers\Keys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * createShareGrant: a `dca-share+jwt` recipient grant
 * (docs/spec-profile--recipient-grant-unlock.md §2.1), mirroring
 * packages/capsule-server/src/__tests__/dca-v1-share-grant.test.ts. The JS
 * reference verifier checks PHP-minted grants in interop/php-round-trip.test.ts.
 */
final class ShareGrantTest extends TestCase
{
    private const ORIGIN = 'https://www.acme-news.example';
    private const KID = 'sign-2026-12';
    private const NOW = '2025-10-23T14:20:00.000Z';
    private const IAT = 1761229200;

    /** @var array{privatePem:string, publicPem:string} */
    private static array $signer;
    /** @var array{privatePem:string, publicPem:string} */
    private static array $issuer;

    public static function setUpBeforeClass(): void
    {
        self::$signer = Keys::generateEcdsaP256();
        self::$issuer = Keys::generateEcdhP256();
    }

    private static function publisher(?string $signingKeyPem = null, string $kid = self::KID): Publisher
    {
        return new Publisher(
            new PublisherConfig(
                origin: self::ORIGIN,
                signingKeyPem: $signingKeyPem ?? self::$signer['privatePem'],
                signingKid: $kid,
                issuers: [new IssuerConfig('sesamy', 'enc-1', self::$issuer['publicPem'])],
            ),
            new TestSources(static fn (): \DateTimeImmutable => new \DateTimeImmutable(self::NOW)),
        );
    }

    /** @param array<string, mixed> $overrides */
    private static function mint(array $overrides = []): string
    {
        return self::publisher()->createShareGrant(new ShareGrantOptions(...($overrides + [
            'resourceId' => 'article-123',
            'contentNames' => ['bodytext'],
            'expiresInSeconds' => 3600,
        ])));
    }

    public function testMintsADcaShareJwtWithTheProfilesClaims(): void
    {
        $token = self::mint();
        $jwt = Spec::decodeJwt($token);
        self::assertSame(['typ' => 'dca-share+jwt', 'alg' => 'ES256', 'kid' => self::KID], $jwt['header']);
        self::assertSame(['publisher', 'sub', 'contentNames', 'iat', 'exp', 'jti'], array_keys($jwt['payload']));
        self::assertSame(self::ORIGIN, $jwt['payload']['publisher']);
        self::assertSame('article-123', $jwt['payload']['sub']);
        self::assertSame(['bodytext'], $jwt['payload']['contentNames']);
        self::assertSame(self::IAT, $jwt['payload']['iat']);
        self::assertSame(self::IAT + 3600, $jwt['payload']['exp']);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22,256}$/', $jwt['payload']['jti']);
        self::assertTrue(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], self::$signer['publicPem']));
    }

    public function testExpiresAtSetsExpToThatInstantInWholeSeconds(): void
    {
        $token = self::mint([
            'expiresInSeconds' => null,
            'expiresAt' => (new \DateTimeImmutable(self::NOW))->modify('+7 days +999 milliseconds'),
        ]);
        self::assertSame(self::IAT + 7 * 24 * 3600, Spec::decodeJwt($token)['payload']['exp']);
    }

    public function testCarriesTheOptionalNbfIssAndAud(): void
    {
        $payload = Spec::decodeJwt(self::mint([
            'notBefore' => (new \DateTimeImmutable(self::NOW))->modify('+60 seconds'),
            'issuingAuthority' => 'sesamy',
            'audience' => 'sesamy-unlock',
        ]))['payload'];
        self::assertSame(['publisher', 'sub', 'contentNames', 'iat', 'exp', 'nbf', 'iss', 'aud', 'jti'], array_keys($payload));
        self::assertSame(self::IAT + 60, $payload['nbf']);
        self::assertSame('sesamy', $payload['iss']);
        self::assertSame('sesamy-unlock', $payload['aud']);
        self::assertSame(['a', 'b'], Spec::decodeJwt(self::mint(['audience' => ['a', 'b']]))['payload']['aud']);
    }

    public function testEachGrantHasAFreshJti(): void
    {
        self::assertNotSame(Spec::decodeJwt(self::mint())['payload']['jti'], Spec::decodeJwt(self::mint())['payload']['jti']);
    }

    public function testAGrantSignedWithAnotherKeyDoesNotVerifyUnderThePublishersKey(): void
    {
        $other = Keys::generateEcdsaP256();
        $jwt = Spec::decodeJwt(self::publisher($other['privatePem'])->createShareGrant(new ShareGrantOptions('article-123', ['bodytext'], 3600)));
        self::assertFalse(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], self::$signer['publicPem']));
        self::assertTrue(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], $other['publicPem']));
    }

    public function testRefusesAnInputTheProfileDoesNotAdmit(): void
    {
        $now = new \DateTimeImmutable(self::NOW);
        $refusals = [
            '/exactly one of/' => [
                ['expiresAt' => $now->modify('+1 second')],
                ['expiresInSeconds' => null],
            ],
            '/expiresInSeconds must be a positive whole number/' => [
                ['expiresInSeconds' => 0],
                ['expiresInSeconds' => -60],
                ['expiresInSeconds' => 9007199254740992],
            ],
            '/expiresAt must be a Date in the future/' => [
                ['expiresInSeconds' => null, 'expiresAt' => $now],
                ['expiresInSeconds' => null, 'expiresAt' => $now->modify('-1 second')],
            ],
            '/sharing scope was not authorized/' => [
                ['contentNames' => []],
                ['contentNames' => ['bodytext', 'bodytext']],
                ['contentNames' => array_map(static fn (int $i): string => "item$i", range(0, 64))],
                ['contentNames' => ['1body']],
                ['contentNames' => ['a' => 'bodytext']],
                ['resourceId' => ''],
                ['notBefore' => $now->modify('+3600 seconds')],
                ['issuingAuthority' => ''],
                ['audience' => []],
                ['audience' => ['a', 'a']],
                ['audience' => "bad\x01"],
            ],
        ];
        foreach ($refusals as $pattern => $cases) {
            foreach ($cases as $case) {
                try {
                    self::mint($case);
                    self::fail('expected a refusal for ' . json_encode($case));
                } catch (PublisherException $e) {
                    self::assertMatchesRegularExpression($pattern, $e->getMessage());
                }
            }
        }
    }

    public function testAKidTheProfileDoesNotAdmitCannotSignAGrant(): void
    {
        $this->expectException(PublisherException::class);
        $this->expectExceptionMessageMatches('/configured signing key/');
        self::publisher(null, str_repeat('k', 257))->createShareGrant(new ShareGrantOptions('article-123', ['bodytext'], 3600));
    }
}
