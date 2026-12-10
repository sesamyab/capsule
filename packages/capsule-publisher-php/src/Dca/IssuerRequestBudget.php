<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * An issuer's trusted caps on one unlock request, which the publisher checks
 * each render against so it never publishes a page the issuer refuses
 * (reference core-publisher/issuerRequestBudget.js; js/PORTING.md
 * "Reference request budgets").
 *
 * @internal
 */
final class IssuerRequestBudget
{
    public const DEFAULTS = ['maxBodyBytes' => 65536, 'maxEntries' => 16, 'maxEntriesPerGroup' => 4];

    private const MAX_SAFE_INTEGER = 9007199254740991;

    /**
     * @param array<mixed>|null $limits
     * @return array{maxBodyBytes: int, maxEntries: int, maxEntriesPerGroup: int}
     */
    public static function limits(?array $limits): array
    {
        $resolved = self::DEFAULTS;
        foreach ($limits ?? [] as $name => $value) {
            if (!is_string($name) || !array_key_exists($name, self::DEFAULTS) || !is_int($value) || $value <= 0 || $value > self::MAX_SAFE_INTEGER) {
                throw new PublisherException("invalid issuer request limit $name");
            }
            $resolved[$name] = $value;
        }
        return $resolved;
    }

    /**
     * The widest request a client sends this issuer for the page: every sealed
     * content key, plus the period keys of every group an item is wrapped
     * under. Refused when it exceeds the issuer's entry or byte caps.
     *
     * @param array<string, mixed> $dcaData
     * @param array<string, mixed> $block this issuer's issuerData block
     * @param array{maxBodyBytes: int, maxEntries: int, maxEntriesPerGroup: int} $limits
     */
    public static function check(array $dcaData, array $block, array $limits): void
    {
        $groupsNeeded = [];
        foreach ($dcaData['contentData'] as $item) {
            foreach ($item['keys'] ?? [] as $entry) {
                $groupsNeeded[$entry['accessGroup']] = true;
            }
        }
        $sealed = ['contentKeys' => $block['sealed']['contentKeys'] ?? []];
        $periodKeys = array_values(array_filter(
            $block['sealed']['periodKeys'] ?? [],
            static fn (array $record): bool => isset($groupsNeeded[$record['accessGroup']]),
        ));
        if ($periodKeys !== []) {
            $sealed['periodKeys'] = $periodKeys;
        }
        $perGroup = [];
        foreach ($periodKeys as $record) {
            $perGroup[$record['accessGroup']] = ($perGroup[$record['accessGroup']] ?? 0) + 1;
        }
        $failure = null;
        if (count($sealed['contentKeys']) + count($periodKeys) > $limits['maxEntries']) {
            $failure = 'maxEntries';
        } elseif ($perGroup !== [] && max($perGroup) > $limits['maxEntriesPerGroup']) {
            $failure = 'maxEntriesPerGroup';
        }
        if ($failure !== null) {
            throw new PublisherException("issuer {$block['issuerName']} publication exceeds $failure");
        }
        $request = [
            'version' => $dcaData['version'],
            'issuerName' => $block['issuerName'],
            'resourceJWT' => $dcaData['resourceJWT'],
            'keyId' => $block['keyId'],
            'sealed' => $sealed,
        ];
        if (strlen(Json::encode($request)) > $limits['maxBodyBytes']) {
            throw new PublisherException("issuer {$block['issuerName']} publication exceeds maxBodyBytes");
        }
    }
}
