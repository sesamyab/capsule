<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher;

/**
 * A fixed clock and random stream, for reproducing test vectors only.
 * Mirrors `DcaTestSources`; a production publisher never takes one.
 *
 * @internal
 */
final class TestSources
{
    /**
     * @param (\Closure(): \DateTimeInterface)|null $clock
     * @param (\Closure(int): string)|null          $random n bytes per call
     */
    public function __construct(
        public readonly ?\Closure $clock = null,
        public readonly ?\Closure $random = null,
    ) {
    }
}
