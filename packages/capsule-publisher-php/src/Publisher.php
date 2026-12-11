<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

use OpenSSLAsymmetricKey;
use Sesamy\Capsule\Publisher\Crypto\Encoding;
use Sesamy\Capsule\Publisher\Dca\Bind;
use Sesamy\Capsule\Publisher\Dca\ContentProtection;
use Sesamy\Capsule\Publisher\Dca\IssuerRequestBudget;
use Sesamy\Capsule\Publisher\Dca\Jwt;
use Sesamy\Capsule\Publisher\Dca\KeySealing;
use Sesamy\Capsule\Publisher\Dca\Markup;
use Sesamy\Capsule\Publisher\Dca\Names;
use Sesamy\Capsule\Publisher\Dca\Origin;
use Sesamy\Capsule\Publisher\Dca\PeriodKeys;
use Sesamy\Capsule\Publisher\Dca\ResourceData;
use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * DCA v1 publisher, wire-identical to `createDcaPublisher` of
 * `@sesamy/capsule-server` 1.0.
 *
 * Every issuer is supplied every item's content key and every access group's
 * period keys. Period keys come from the canonical chain-key construction over
 * `periodKeySecret`, so every node holding the same secret and period length
 * derives the same period key for an (accessGroup, period). Pages carry base
 * period keys only: no chain keys and no `periodGeometry`.
 */
final class Publisher
{
    private const RENDER_ID_BYTES = 16;
    private const CONTENT_KEY_BYTES = 16;
    private const MAX_HANDLING_CHARS = 64 * 1024;
    private const MAX_SAFE_INTEGER = 9007199254740991;

    private readonly string $origin;
    private readonly OpenSSLAsymmetricKey $signingKey;
    private readonly string $signingKid;
    private readonly ?PeriodKeys $periodKeys;
    private readonly int $periodMinutes;
    /** @var list<array{issuerName: string, keyId: string, algorithm: string, key: OpenSSLAsymmetricKey, modulusBits: int, limits: array{maxBodyBytes: int, maxEntries: int, maxEntriesPerGroup: int}}> */
    private readonly array $issuers;
    private readonly \Closure $clock;
    private readonly \Closure $random;

    /**
     * Every configuration and key error throws here.
     *
     * @param TestSources|null $sources a fixed clock and random stream, for test vectors only (internal)
     *
     * @throws PublisherException
     */
    public function __construct(PublisherConfig $config, ?TestSources $sources = null)
    {
        if ($config->signingKid === '') {
            throw new PublisherException('signingKid is required');
        }
        if (!Names::isUtf8($config->signingKid)) {
            throw new PublisherException('signingKid is not valid UTF-8');
        }
        $this->signingKid = $config->signingKid;
        $this->signingKey = self::importSigningKey($config->signingKeyPem);
        $this->periodKeys = $config->periodKeySecret === null
            ? null
            : new PeriodKeys(self::decodePeriodKeySecret($config->periodKeySecret), $config->periodMinutes);

        $imported = [];
        foreach ($config->issuers as $issuer) {
            if (!$issuer instanceof IssuerConfig) {
                throw new PublisherException('issuers are IssuerConfig objects');
            }
            $imported[] = KeySealing::importIssuerKey($issuer->issuerName, $issuer->publicKeyPem);
        }

        if (!Origin::isSignable($config->origin)) {
            throw new PublisherException('origin must be the canonical https publisher context origin');
        }
        $this->origin = $config->origin;
        if ($config->issuers === []) {
            throw new PublisherException('a publisher needs at least one issuer');
        }
        PeriodKeys::checkPeriodMinutes($config->periodMinutes);
        $this->periodMinutes = $config->periodMinutes;

        $issuers = [];
        foreach (array_values($config->issuers) as $index => $issuer) {
            Names::issuerName($issuer->issuerName);
            foreach ($issuers as $seen) {
                if ($seen['issuerName'] === $issuer->issuerName) {
                    throw new PublisherException("issuerName \"{$issuer->issuerName}\" is configured more than once");
                }
            }
            if ($issuer->keyId === '') {
                throw new PublisherException("issuer \"{$issuer->issuerName}\" needs a nonempty keyId");
            }
            if (!Names::isUtf8($issuer->keyId)) {
                throw new PublisherException("issuer \"{$issuer->issuerName}\" keyId is not valid UTF-8");
            }
            $issuers[] = [
                'issuerName' => $issuer->issuerName,
                'keyId' => $issuer->keyId,
                'algorithm' => $imported[$index]['algorithm'],
                'key' => $imported[$index]['key'],
                'modulusBits' => $imported[$index]['modulusBits'],
                'limits' => IssuerRequestBudget::limits($issuer->limits),
            ];
        }
        $this->issuers = $issuers;

        $this->clock = $sources?->clock ?? static fn (): \DateTimeInterface => new \DateTimeImmutable('now');
        $this->random = $sources?->random ?? static fn (int $n): string => random_bytes($n);
    }

    /**
     * Seal one page.
     *
     * @throws PublisherException
     */
    public function render(RenderOptions $options): RenderResult
    {
        if (ResourceData::isRecord($options->data)) {
            self::checkSesamyData($options->data);
        }
        $resourceId = Names::resourceId($options->resourceId);
        $data = ResourceData::snapshot($options->data);
        $items = $this->admitItems($options->items);

        $nowMs = $this->nowMs();

        // Access groups in the order the items first name them. Their labels
        // and period keys are settled before anything is drawn.
        $groups = [];
        foreach ($items as $item) {
            foreach ($item->accessGroups as $group) {
                if (!in_array($group, $groups, true)) {
                    $groups[] = $group;
                }
            }
        }
        $labels = $groups === [] ? [] : PeriodKeys::labelsFor($nowMs, $this->periodMinutes);
        $periodKeys = [];
        foreach ($groups as $group) {
            foreach ($labels as $t) {
                $periodKeys[$group][$t] = $this->periodKeys->periodKey($group, $t);
            }
        }

        // docs/spec--core-protocol.md §4.1: a fresh random renderId per render.
        // docs/spec--content-protection.md §3.1: a fresh content key per item.
        $renderIdBytes = ($this->random)(self::RENDER_ID_BYTES);
        if (strlen($renderIdBytes) !== self::RENDER_ID_BYTES) {
            throw new PublisherException('the random source supplied an invalid renderId');
        }
        $renderId = Encoding::toBase64Url($renderIdBytes);
        $contentKeys = [];
        foreach ($items as $item) {
            $contentKeys[$item->name] = ($this->random)(self::CONTENT_KEY_BYTES);
        }

        $resource = [
            'renderId' => $renderId,
            'origin' => $this->origin,
            'issuedAt' => self::isoInstant($nowMs),
            'resourceId' => $resourceId,
            'data' => $data,
        ];
        $resourceJwt = Jwt::signResource($resource, $this->signingKey, $this->signingKid);

        $contentData = [];
        $sealedContent = [];
        foreach ($items as $item) {
            $sealedContent[$item->name] = Encoding::toBase64Url(
                ContentProtection::sealContent($contentKeys[$item->name], $renderId, $item->name, $item->value),
            );
            $record = ['contentName' => $item->name, 'contentType' => $item->contentType];
            if ($item->accessGroups !== []) {
                $record['keys'] = [];
                foreach ($item->accessGroups as $group) {
                    foreach ($labels as $t) {
                        $record['keys'][] = [
                            'accessGroup' => $group,
                            'period' => $t,
                            'key' => Encoding::toBase64Url(ContentProtection::wrapContentKey(
                                $periodKeys[$group][$t],
                                $contentKeys[$item->name],
                                $renderId,
                                $item->name,
                                $group,
                                $t,
                            )),
                        ];
                    }
                }
            }
            $contentData[] = $record;
        }

        // The issuer supply plan: every issuer is sealed every item's content
        // key and every group's period keys, in item and group order.
        $issuerData = [];
        foreach ($this->issuers as $issuer) {
            $sealed = ['contentKeys' => []];
            foreach ($items as $item) {
                $sealed['contentKeys'][] = [
                    'contentName' => $item->name,
                    'key' => $this->sealTo($issuer, $contentKeys[$item->name], Bind::content($renderId, $item->name)),
                ];
            }
            $sealedPeriodKeys = [];
            foreach ($groups as $group) {
                foreach ($labels as $t) {
                    $sealedPeriodKeys[] = [
                        'accessGroup' => $group,
                        'period' => $t,
                        'key' => $this->sealTo($issuer, $periodKeys[$group][$t], Bind::period($renderId, $group, $t)),
                    ];
                }
            }
            if ($sealedPeriodKeys !== []) {
                $sealed['periodKeys'] = $sealedPeriodKeys;
            }
            $issuerData[] = ['issuerName' => $issuer['issuerName'], 'sealed' => $sealed, 'keyId' => $issuer['keyId']];
        }

        $dcaData = [
            'version' => '1',
            'resource' => $resource,
            'resourceJWT' => $resourceJwt,
            'contentData' => $contentData,
            'issuerData' => $issuerData,
        ];
        foreach ($this->issuers as $index => $issuer) {
            IssuerRequestBudget::check($dcaData, $issuerData[$index], $issuer['limits']);
        }

        return new RenderResult($dcaData, $sealedContent, Markup::write($dcaData, $sealedContent));
    }

    /**
     * Mint a `dca-share+jwt` recipient grant
     * (docs/spec-profile--recipient-grant-unlock.md §2.1), signed with the
     * publisher's signing key and kid. The caller must already have
     * authorized sharing this resource and these items for this lifetime.
     *
     * @throws PublisherException
     */
    public function createShareGrant(ShareGrantOptions $options): string
    {
        $nowMs = $this->nowMs();
        $iat = self::floorDiv($nowMs, 1000);
        if ($options->expiresInSeconds !== null && $options->expiresAt === null) {
            if ($options->expiresInSeconds <= 0 || $options->expiresInSeconds > self::MAX_SAFE_INTEGER) {
                throw new PublisherException('createShareGrant: expiresInSeconds must be a positive whole number');
            }
            $exp = $iat + $options->expiresInSeconds;
        } elseif ($options->expiresAt !== null && $options->expiresInSeconds === null) {
            $expiresAtMs = self::epochMs($options->expiresAt);
            if ($expiresAtMs <= $nowMs) {
                throw new PublisherException('createShareGrant: expiresAt must be a Date in the future');
            }
            $exp = self::floorDiv($expiresAtMs, 1000);
        } else {
            throw new PublisherException('createShareGrant: give exactly one of expiresInSeconds or expiresAt');
        }
        $claims = [
            'publisher' => $this->origin,
            'sub' => $options->resourceId,
            'contentNames' => $options->contentNames,
            'iat' => $iat,
            'exp' => $exp,
        ];
        if ($options->notBefore !== null) {
            $claims['nbf'] = self::floorDiv(self::epochMs($options->notBefore), 1000);
        }
        if ($options->issuingAuthority !== null) {
            $claims['iss'] = $options->issuingAuthority;
        }
        if ($options->audience !== null) {
            $claims['aud'] = $options->audience;
        }
        return Jwt::mintRecipientGrant($claims, $this->signingKey, $this->signingKid);
    }

    /**
     * @param array<mixed> $items
     * @return list<ContentItem>
     */
    private function admitItems(array $items): array
    {
        $admitted = [];
        $names = [];
        foreach ($items as $item) {
            if (!$item instanceof ContentItem) {
                throw new PublisherException('a render item is a ContentItem');
            }
            Names::contentName($item->name);
            if (isset($names[$item->name])) {
                throw new PublisherException("content \"{$item->name}\" is already in this render");
            }
            $names[$item->name] = true;
            $type = $item->contentType;
            if (!Names::isUtf8($type) || strlen($type) > self::MAX_HANDLING_CHARS) {
                throw new PublisherException("content \"{$item->name}\" has malformed or oversized handling metadata");
            }
            if (!array_is_list($item->accessGroups)) {
                throw new PublisherException("content \"{$item->name}\" accessGroups are a list");
            }
            foreach ($item->accessGroups as $group) {
                Names::accessGroup($group);
            }
            if ($this->periodKeys === null && $item->accessGroups !== []) {
                throw new PublisherException(
                    "content \"{$item->name}\" names accessGroups, and this publisher holds no periodKeySupply to wrap under",
                );
            }
            $admitted[] = $item;
        }
        if ($admitted === []) {
            throw new PublisherException('a render needs at least one content item');
        }
        return $admitted;
    }

    /**
     * @param array{algorithm: string, key: OpenSSLAsymmetricKey, modulusBits: int} $issuer
     */
    private function sealTo(array $issuer, string $keyBytes, string $bind): string
    {
        return KeySealing::seal($keyBytes, $issuer['algorithm'], $issuer['key'], $issuer['modulusBits'], $bind);
    }

    private function nowMs(): int
    {
        $now = ($this->clock)();
        if (!$now instanceof \DateTimeInterface) {
            throw new PublisherException('a publisher render instant is a valid date');
        }
        return self::epochMs($now);
    }

    /**
     * The Sesamy issuer reads these `data` members; the protocol admits any
     * JSON object, so they are checked here when present.
     *
     * @param array<mixed>|\stdClass $data
     */
    private static function checkSesamyData(array|\stdClass $data): void
    {
        $members = $data instanceof \stdClass ? get_object_vars($data) : $data;
        if (array_key_exists('entitlementScopes', $members)) {
            $scopes = $members['entitlementScopes'];
            $valid = is_array($scopes) && array_is_list($scopes);
            foreach ($valid ? $scopes : [] as $scope) {
                $valid = $valid && is_string($scope) && $scope !== '';
            }
            if (!$valid) {
                throw new PublisherException('render: data.entitlementScopes must be a list of non-empty strings');
            }
        }
        foreach (['paywallUrl', 'resourceUrl'] as $member) {
            if (array_key_exists($member, $members) && !self::isHttpsUrl($members[$member])) {
                throw new PublisherException("render: data.$member must be an absolute https URL");
            }
        }
    }

    /**
     * An absolute https URL, admitted as a subset of what `new URL()` takes:
     * the authority is a signable origin's host and port (no userinfo, no
     * percent-encoding, no IPv6), and nothing in it is a space or a control
     * character.
     */
    private static function isHttpsUrl(mixed $value): bool
    {
        if (!is_string($value) || preg_match('/[\x00-\x20\x7f\\\\]/', $value) === 1) {
            return false;
        }
        if (preg_match('/^https:\/\/([^\/?#]*)/i', $value, $m) !== 1) {
            return false;
        }
        return Origin::isSignable('https://' . $m[1]);
    }

    private static function importSigningKey(string $pem): OpenSSLAsymmetricKey
    {
        $key = @openssl_pkey_get_private($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        while (openssl_error_string() !== false) {
            // drain the error queue a failed import leaves behind
        }
        if (
            $key === false
            || $details === false
            || $details['type'] !== OPENSSL_KEYTYPE_EC
            || ($details['ec']['curve_name'] ?? null) !== 'prime256v1'
        ) {
            throw new PublisherException('signingKeyPem is not an ES256 (ECDSA P-256) private key');
        }
        return $key;
    }

    /** base64 or base64url, padding optional, exactly 32 bytes. */
    private static function decodePeriodKeySecret(string $secret): string
    {
        if (preg_match('/^[A-Za-z0-9+\/_-]+={0,2}\z/', $secret) !== 1) {
            throw new PublisherException('periodKeySecret must be a base64 or base64url string');
        }
        $unpadded = rtrim(strtr($secret, '-_', '+/'), '=');
        $bytes = base64_decode($unpadded . str_repeat('=', (4 - strlen($unpadded) % 4) % 4), true);
        if ($bytes === false) {
            throw new PublisherException('periodKeySecret must be a base64 or base64url string');
        }
        if (strlen($bytes) !== PeriodKeys::SECRET_BYTES) {
            throw new PublisherException(
                'periodKeySecret must decode to exactly ' . PeriodKeys::SECRET_BYTES . ' bytes, got ' . strlen($bytes),
            );
        }
        return $bytes;
    }

    private static function epochMs(\DateTimeInterface $instant): int
    {
        return (int) $instant->format('U') * 1000 + intdiv((int) $instant->format('u'), 1000);
    }

    /** RFC 3339 in UTC with milliseconds, as JavaScript's Date#toISOString writes it. */
    private static function isoInstant(int $epochMs): string
    {
        $seconds = self::floorDiv($epochMs, 1000);
        return gmdate('Y-m-d\TH:i:s', $seconds) . sprintf('.%03dZ', $epochMs - $seconds * 1000);
    }

    private static function floorDiv(int $a, int $b): int
    {
        return intdiv($a - ((($a % $b) + $b) % $b), $b);
    }
}
