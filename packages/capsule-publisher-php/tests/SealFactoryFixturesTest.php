<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\ContentItem;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\RenderOptions;
use Sesamy\Capsule\Publisher\RenderResult;
use Sesamy\Capsule\Publisher\TestSources;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * Replays the upstream Sealer factory records (test-fixtures/dca-v1/fixtures/
 * v1/reference/protocol-regressions/seal-factory-*.json) through the PHP
 * publisher with the record's clock and random stream, as
 * packages/capsule-server/src/__tests__/dca-v1-fixtures.test.ts replays them
 * through createDcaPublisher.
 *
 * The period-key records fix random period keys, which the publisher cannot
 * express: it derives them canonically from periodKeySecret. Those replay with
 * a fixed secret and expect the canonical period keys in place of the fixed
 * ones; every other recorded value is the same. seal-factory-refusals.json is
 * a refusal record of the low-level Sealer; its origin cases are replayed in
 * PublisherConfigTest.
 *
 * Expected values come from the record and the independent Spec helper, never
 * from src/. Everything deterministic is compared byte for byte; ECDSA
 * signatures and envelopes are randomized, so those are verified and opened.
 */
final class SealFactoryFixturesTest extends TestCase
{
    private const DIR = 'test-fixtures/dca-v1/fixtures/v1/reference/protocol-regressions/';

    /** Any fixed 32 bytes: the period keys are then the canonical construction's. */
    private const SECRET_BYTE = "\x5a";

    /** @return iterable<string, array{string}> */
    public static function records(): iterable
    {
        foreach (['seal-factory-content-key-only', 'seal-factory-period-keys', 'seal-factory-mixed-issuers'] as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('records')]
    public function testReplaysWithTheRecordedClockAndRandomStream(string $name): void
    {
        $record = Spec::fixture(self::DIR . "$name.json");
        $setup = $record['input']['setup'];
        $consumed = 0;
        $random = Spec::streamRandom($setup['randomStream'], $consumed);
        $result = $this->publisherFor($setup, $random)->render(self::renderOf($record));

        $secret = str_repeat(self::SECRET_BYTE, 32);
        $this->checkRender(
            $record,
            $result,
            $consumed,
            static fn (string $group, string $t): string => Spec::canonicalPeriodKey($secret, $group, 1, 60, $t),
        );
    }

    public function testInfersEachIssuersAlgorithmFromItsPem(): void
    {
        $record = Spec::fixture(self::DIR . 'seal-factory-mixed-issuers.json');
        $setup = $record['input']['setup'];
        $consumed = 0;
        $result = $this->publisherFor($setup, Spec::streamRandom($setup['randomStream'], $consumed))->render(self::renderOf($record));
        // An ECDH envelope is 97 bytes, an RSA one the modulus width.
        $widths = array_map(
            static fn (array $block): int => strlen(Spec::fromB64u($block['sealed']['contentKeys'][0]['key'])),
            $result->dcaData['issuerData'],
        );
        self::assertSame([97, 256], $widths);
    }

    /** @param array<string, mixed> $setup */
    private function publisherFor(array $setup, \Closure $random): Publisher
    {
        $instant = $setup['fixedInstant'];
        return new Publisher(
            new PublisherConfig(
                origin: $setup['origin'],
                signingKeyPem: $setup['testKeyDocuments']['signingKeys'][$setup['signingKid']],
                signingKid: $setup['signingKid'],
                issuers: array_map(
                    static fn (array $issuer): IssuerConfig => new IssuerConfig(
                        $issuer['issuerName'],
                        $issuer['keyId'],
                        $setup['testKeyDocuments']['issuerPublicKeys'][$issuer['keyId']],
                    ),
                    $setup['issuers'],
                ),
                periodKeySecret: isset($setup['fixedPeriodKeys']) ? Spec::b64u(str_repeat(self::SECRET_BYTE, 32)) : null,
            ),
            new TestSources(static fn (): \DateTimeImmutable => $instant, $random),
        );
    }

    /** The record's calls as one render. @param array<string, mixed> $record */
    private static function renderOf(array $record): RenderOptions
    {
        $resourceId = null;
        $data = null;
        $items = [];
        foreach ($record['input']['calls'] as [$member, $args]) {
            if ($member === 'resource') {
                [$resourceId, $data] = $args;
            } elseif ($member === 'content') {
                [$name, $value, $contentType, $options] = $args;
                $items[] = new ContentItem($name, $value, $contentType, $options['accessGroups'] ?? []);
            }
        }
        return new RenderOptions($resourceId, (object) $data, $items);
    }

    /** @param array<string, mixed> $record */
    private function checkRender(array $record, RenderResult $result, int $consumed, \Closure $periodKeyOf): void
    {
        $setup = $record['input']['setup'];
        $expected = $record['expected'];
        $dcaData = $result->dcaData;
        $draws = $expected['draws'];
        $drawOf = static function (string $kind, ?string $contentName = null) use ($draws): string {
            foreach ($draws as $draw) {
                if ($draw['draw'] === $kind && ($draw['contentName'] ?? null) === $contentName) {
                    return $draw['bytes'];
                }
            }
            throw new \RuntimeException("no $kind draw");
        };

        // The draws cover the stream, and the render drew exactly the stream.
        $offset = 0;
        foreach ($draws as $draw) {
            self::assertSame($offset, $draw['offset']);
            self::assertSame(bin2hex(substr($setup['randomStream'], $offset, $draw['length'])), bin2hex($draw['bytes']));
            $offset += $draw['length'];
        }
        self::assertSame(strlen($setup['randomStream']), $offset);
        self::assertSame(strlen($setup['randomStream']), $consumed);
        self::assertCount(1 + count($expected['content']), $draws);

        // The signed resource, byte for byte, and the signature over it.
        self::assertSame('1', $dcaData['version']);
        [$headerSegment, $payloadSegment] = explode('.', $dcaData['resourceJWT']);
        self::assertSame(
            Spec::b64u(json_encode(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => $setup['signingKid']], JSON_UNESCAPED_SLASHES)),
            $headerSegment,
        );
        $expectedResource = json_encode(self::objects($expected['resource']), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        self::assertSame(Spec::b64u($expectedResource), $payloadSegment);
        self::assertSame($expectedResource, json_encode($dcaData['resource'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $jwt = Spec::decodeJwt($dcaData['resourceJWT']);
        $renderId = $jwt['payload']['renderId'];
        self::assertSame(Spec::b64u($drawOf('renderId')), $renderId);
        self::assertTrue(Spec::verifyEs256($jwt['signingInput'], $jwt['signature'], $expected['signingPublicKey']));

        // Each item: its AAD, its ciphertext and its wraps, byte for byte.
        $contentNames = array_keys($expected['content']);
        self::assertSame($contentNames, array_column($dcaData['contentData'], 'contentName'));
        self::assertSame($contentNames, array_keys($result->sealedContent));
        $labels = isset($setup['fixedPeriodKeys']) ? array_keys(reset($setup['fixedPeriodKeys'])) : [];
        $groupsOf = [];
        foreach ($record['input']['calls'] as [$member, $args]) {
            if ($member === 'content') {
                $groupsOf[$args[0]] = $args[3]['accessGroups'] ?? [];
            }
        }
        foreach ($expected['content'] as $contentName => ['aad' => $aad, 'plaintext' => $plaintext]) {
            $item = $dcaData['contentData'][array_search($contentName, $contentNames, true)];
            self::assertArrayNotHasKey('nonce', $item);
            self::assertArrayNotHasKey('aad', $item);
            self::assertSame(bin2hex($aad), bin2hex(Spec::contentAad($renderId, $contentName)));
            $contentKey = $drawOf('contentKey', $contentName);
            self::assertSame(
                Spec::b64u(Spec::aesGcmEncrypt($contentKey, str_repeat("\x00", 12), $plaintext, $aad)),
                $result->sealedContent[$contentName],
            );

            $coordinates = [];
            foreach ($groupsOf[$contentName] as $group) {
                foreach ($labels as $t) {
                    $coordinates[] = "$group $t";
                }
            }
            self::assertSame(
                $coordinates,
                array_map(static fn (array $entry): string => "{$entry['accessGroup']} {$entry['period']}", $item['keys'] ?? []),
            );
            foreach ($item['keys'] ?? [] as $entry) {
                $keys = array_keys($entry);
                sort($keys);
                self::assertSame(['accessGroup', 'key', 'period'], $keys);
                $nonce = Spec::wrapNonce($renderId, $contentName, $entry['accessGroup'], $entry['period']);
                self::assertSame(
                    Spec::b64u(Spec::aesGcmEncrypt($periodKeyOf($entry['accessGroup'], $entry['period']), $nonce, $contentKey)),
                    $entry['key'],
                );
            }
        }

        // Each issuer block in config order; each envelope opens at its BIND to its key.
        self::assertSame(
            array_map(static fn (array $issuer): array => [$issuer['issuerName'], $issuer['keyId']], $setup['issuers']),
            array_map(static fn (array $block): array => [$block['issuerName'], $block['keyId']], $dcaData['issuerData']),
        );
        $envelopes = [];
        foreach ($dcaData['issuerData'] as $block) {
            self::assertSame(['issuerName', 'sealed', 'keyId'], array_keys($block));
            foreach ($block['sealed']['contentKeys'] ?? [] as $entry) {
                $envelopes[] = [['issuerName' => $block['issuerName'], 'contentName' => $entry['contentName']], $entry['key'], $block['keyId']];
            }
            foreach ($block['sealed']['periodKeys'] ?? [] as $entry) {
                $envelopes[] = [
                    ['issuerName' => $block['issuerName'], 'accessGroup' => $entry['accessGroup'], 't' => $entry['period']],
                    $entry['key'],
                    $block['keyId'],
                ];
            }
        }
        self::assertCount(count($expected['envelopes']), $envelopes);
        foreach ($envelopes as [$at, $envelope, $keyId]) {
            $recorded = array_values(array_filter(
                $expected['envelopes'],
                static function (array $entry) use ($at): bool {
                    foreach (['issuerName', 'contentName', 'accessGroup', 't'] as $member) {
                        if (($entry[$member] ?? null) !== ($at[$member] ?? null)) {
                            return false;
                        }
                    }
                    return true;
                },
            ));
            self::assertCount(1, $recorded);
            $bind = isset($at['contentName'])
                ? Spec::contentBind($renderId, $at['contentName'])
                : Spec::periodBind($renderId, $at['accessGroup'], $at['t']);
            self::assertSame($recorded[0]['bind'], $bind);
            $key = isset($at['contentName']) ? $drawOf('contentKey', $at['contentName']) : $periodKeyOf($at['accessGroup'], $at['t']);
            $algorithm = null;
            foreach ($setup['issuers'] as $issuer) {
                if ($issuer['issuerName'] === $at['issuerName']) {
                    $algorithm = $issuer['algorithm'];
                }
            }
            $privateKey = $expected['issuerPrivateKeys'][$keyId];
            $opened = $algorithm === 'rsa-oaep'
                ? Spec::openRsaEnvelope($envelope, $bind, $privateKey)
                : Spec::openEcdhEnvelope($envelope, $bind, $privateKey);
            self::assertSame(bin2hex($key), bin2hex($opened));
        }
    }

    /** Fixture JSON objects back as objects, so `{}` encodes as `{}`. */
    private static function objects(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }
        $mapped = array_map(self::objects(...), $value);
        return array_is_list($value) && $value !== [] ? $mapped : (object) $mapped;
    }
}
