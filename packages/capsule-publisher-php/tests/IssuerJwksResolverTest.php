<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Tests;

use PHPUnit\Framework\TestCase;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Jwks\HttpClient;
use Sesamy\Capsule\Publisher\Jwks\IssuerJwksResolver;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\Tests\Helpers\Keys;
use Sesamy\Capsule\Publisher\Tests\Helpers\Spec;

/**
 * The issuer JWKS keys come back as SPKI PEM that IssuerConfig takes, and the
 * publisher reads the same envelope algorithm off them.
 */
final class IssuerJwksResolverTest extends TestCase
{
    public function testActiveKeysBecomeIssuerConfigPems(): void
    {
        $ec = openssl_pkey_get_details(openssl_pkey_get_private(Keys::generateEcdhP256()['privatePem']));
        $rsa = openssl_pkey_get_details(openssl_pkey_get_private(Keys::generateRsa()['privatePem']));
        $jwks = ['keys' => [
            ['kty' => 'EC', 'crv' => 'P-256', 'kid' => 'enc-ecdh', 'use' => 'enc', 'x' => Spec::b64u($ec['ec']['x']), 'y' => Spec::b64u($ec['ec']['y'])],
            ['kty' => 'RSA', 'kid' => 'enc-rsa', 'n' => Spec::b64u($rsa['rsa']['n']), 'e' => Spec::b64u($rsa['rsa']['e'])],
            ['kty' => 'RSA', 'kid' => 'old', 'status' => 'retired', 'n' => 'AQAB', 'e' => 'AQAB'],
        ]];
        $http = new class (json_encode($jwks)) implements HttpClient {
            public function __construct(private readonly string $body)
            {
            }

            public function get(string $url, array $headers = [], int $timeoutMs = 5000): array
            {
                return ['status' => 200, 'body' => $this->body, 'headers' => []];
            }
        };
        $keys = (new IssuerJwksResolver(http: $http))->getActiveIssuerKeys('https://api.acme-issuer.example/jwks.json');

        self::assertSame(['enc-ecdh', 'enc-rsa'], array_column($keys, 'kid'));
        self::assertSame(['ecdh-p256', 'rsa-oaep'], array_column($keys, 'algorithm'));
        self::assertSame($ec['ec']['x'], openssl_pkey_get_details(openssl_pkey_get_public($keys[0]['publicKeyPem']))['ec']['x']);
        $imported = openssl_pkey_get_details(openssl_pkey_get_public($keys[1]['publicKeyPem']))['rsa'];
        self::assertSame(bin2hex($rsa['rsa']['n']), bin2hex($imported['n']));
        self::assertSame(bin2hex($rsa['rsa']['e']), bin2hex($imported['e']));

        $signer = Keys::generateEcdsaP256();
        $publisher = new Publisher(new PublisherConfig(
            origin: 'https://www.acme-news.example',
            signingKeyPem: $signer['privatePem'],
            signingKid: 'sign-1',
            issuers: array_map(static fn (array $key): IssuerConfig => new IssuerConfig('sesamy', $key['kid'], $key['publicKeyPem']), [$keys[1]]),
        ));
        self::assertInstanceOf(Publisher::class, $publisher);
    }
}
