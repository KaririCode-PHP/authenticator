<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use Psr\Clock\ClockInterface;

/**
 * PSR-20 clock the test moves forward explicitly — for expiry paths that a
 * frozen clock cannot reach (Spec v4.3.3 §19.2: doubles only at the clock
 * boundary).
 */
final class SteppingClock implements ClockInterface
{
    public function __construct(
        private int $timestamp,
    ) {}

    public function advance(int $seconds): void
    {
        $this->timestamp += $seconds;
    }

    #[\Override]
    public function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . $this->timestamp);
    }
}
