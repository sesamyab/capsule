<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

use Sesamy\Capsule\Publisher\Exceptions\PublisherException;

/**
 * Period labels and period keys.
 *
 * Labels: docs/spec-profile--period-keys.md §5.5 and §6.2. A render ships the
 * period its instant falls in and the next one, each labelled `YYMMDDTHHMM`
 * from the UTC start of the period.
 *
 * Keys: the canonical construction of docs/spec-profile--chain-keys.md §6
 * (`dca-construction-chain-keys`) over the publisher's 32-byte
 * keyDerivationSecret, with chainsPerDay fixed at 1. Only period keys leave
 * this class; chain keys stay internal.
 *
 * @internal
 */
final class PeriodKeys
{
    /** One chain window per UTC day. It enters every period key: changing it is a new generation. */
    public const CHAINS_PER_DAY = 1;

    /** Current period plus one forward. */
    public const SLOTS = 2;

    public const SECRET_BYTES = 32;
    public const KEY_BYTES = 16;

    private const CONSTRUCTION_ID = 'dca-construction-chain-keys';
    private const MAX_POSITIONS_PER_WINDOW = 288;
    private const ROOT = 0x01;
    private const STEP = 0x02;
    private const LEAF = 0x03;

    private readonly int $windowMinutes;
    private readonly int $positionsPerWindow;

    public function __construct(private readonly string $keyDerivationSecret, private readonly int $periodMinutes)
    {
        if (strlen($keyDerivationSecret) !== self::SECRET_BYTES) {
            throw new PublisherException(
                'a period-family generation holds exactly ' . self::SECRET_BYTES . ' key-derivation-secret bytes',
            );
        }
        // §7.2: chainsPerDay divides 1440, periodMinutes divides the window, N <= 288 (§22.1).
        $this->windowMinutes = intdiv(1440, self::CHAINS_PER_DAY);
        if ($periodMinutes <= 0 || $this->windowMinutes % $periodMinutes !== 0) {
            throw new PublisherException("periodMinutes is a positive divisor of {$this->windowMinutes}, got $periodMinutes");
        }
        $this->positionsPerWindow = intdiv($this->windowMinutes, $periodMinutes);
        if ($this->positionsPerWindow > self::MAX_POSITIONS_PER_WINDOW) {
            throw new PublisherException(
                'a chain window holds at most ' . self::MAX_POSITIONS_PER_WINDOW
                . " positions, this geometry asks for {$this->positionsPerWindow}",
            );
        }
    }

    /**
     * The period length every render uses, checked whether or not period keys
     * are configured.
     */
    public static function checkPeriodMinutes(int $periodMinutes): void
    {
        if ($periodMinutes <= 0) {
            throw new PublisherException("period length must be a positive whole number of minutes, got $periodMinutes");
        }
        if (1440 % $periodMinutes !== 0) {
            throw new PublisherException('period length must divide one UTC day');
        }
    }

    /**
     * The labels a render at $epochMs ships: the period it falls in, then the next.
     *
     * @return list<string>
     */
    public static function labelsFor(int $epochMs, int $periodMinutes): array
    {
        $start = self::alignedMinute(intdiv($epochMs - self::floorMod($epochMs, 60000), 60000), $periodMinutes);
        $labels = [];
        for ($slot = 0; $slot < self::SLOTS; $slot++) {
            $labels[] = self::label($start + $slot * $periodMinutes);
        }
        return $labels;
    }

    /**
     * periodKey[t] = Leaf(C[position(t)]), C walked down from the window's
     * root chain key (§6.1, §6.5). Every derivation is HKDF-SHA-256 with an
     * empty salt and 16 octets out (§6.3).
     */
    public function periodKey(string $accessGroup, string $t): string
    {
        Names::accessGroup($accessGroup);
        [$windowStart, $position] = $this->coordinate($t);
        $terminal = $this->positionsPerWindow - 1;
        $chainKey = self::hkdf($this->keyDerivationSecret, $this->contextAt(self::ROOT, $accessGroup, $windowStart, $terminal));
        for ($i = $terminal - 1; $i >= $position; $i--) {
            $chainKey = self::hkdf($chainKey, $this->contextAt(self::STEP, $accessGroup, $windowStart, $i));
        }
        return self::hkdf($chainKey, $this->contextAt(self::LEAF, $accessGroup, $windowStart, $position));
    }

    /**
     * §6.4: u8 domain || u16-prefixed constructionId || u16-prefixed accessGroup
     * || u16 chainsPerDay || u16 periodMinutes || u32 windowStart || u16 position,
     * all big-endian.
     */
    public static function context(
        int $domain,
        string $accessGroup,
        int $chainsPerDay,
        int $periodMinutes,
        int $windowStart,
        int $position,
    ): string {
        return chr($domain)
            . pack('n', strlen(self::CONSTRUCTION_ID)) . self::CONSTRUCTION_ID
            . pack('n', strlen($accessGroup)) . $accessGroup
            . pack('n', $chainsPerDay)
            . pack('n', $periodMinutes)
            . pack('N', $windowStart)
            . pack('n', $position);
    }

    private function contextAt(int $domain, string $accessGroup, int $windowStart, int $position): string
    {
        return self::context($domain, $accessGroup, self::CHAINS_PER_DAY, $this->periodMinutes, $windowStart, $position);
    }

    /**
     * §7.3: M = minutes since the epoch of the label, windowStart = M - (M mod
     * windowMinutes), position = (M - windowStart) / periodMinutes. The label
     * must be a real UTC minute on the family grid.
     *
     * @return array{0: int, 1: int}
     */
    private function coordinate(string $t): array
    {
        if (preg_match('/^(\d{2})(\d{2})(\d{2})T(\d{2})(\d{2})\z/', $t, $m) !== 1) {
            throw new PublisherException("chain-key coordinate \"$t\" is not YYMMDDTHHMM");
        }
        $seconds = gmmktime((int) $m[4], (int) $m[5], 0, (int) $m[2], (int) $m[3], 2000 + (int) $m[1]);
        if ($seconds === false || gmdate('ymd\THi', $seconds) !== $t) {
            throw new PublisherException("chain-key coordinate \"$t\" is not a UTC calendar minute");
        }
        $minutes = intdiv($seconds, 60);
        if ($minutes % $this->periodMinutes !== 0) {
            throw new PublisherException("chain-key coordinate \"$t\" is off the {$this->periodMinutes}-minute family grid");
        }
        $windowStart = $minutes - ($minutes % $this->windowMinutes);
        return [$windowStart, intdiv($minutes - $windowStart, $this->periodMinutes)];
    }

    private static function hkdf(string $ikm, string $info): string
    {
        return hash_hkdf('sha256', $ikm, self::KEY_BYTES, $info, '');
    }

    private static function alignedMinute(int $minute, int $periodMinutes): int
    {
        return $minute - self::floorMod($minute, $periodMinutes);
    }

    /** YYMMDDTHHMM of an epoch minute, UTC, inside 2000 through 2099. */
    private static function label(int $minute): string
    {
        $seconds = $minute * 60;
        $year = (int) gmdate('Y', $seconds);
        if ($year < 2000 || $year > 2099) {
            throw new PublisherException('period date and length must be valid and within 2000 through 2099');
        }
        return gmdate('ymd\THi', $seconds);
    }

    private static function floorMod(int $a, int $b): int
    {
        return (($a % $b) + $b) % $b;
    }
}
