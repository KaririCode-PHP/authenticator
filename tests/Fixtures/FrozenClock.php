<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use Psr\Clock\ClockInterface;

/**
 * PSR-20 clock pinned to one instant — the only time double the tests use
 * (Spec V4.3 §19.2: doubles only at non-deterministic boundaries).
 */
final readonly class FrozenClock implements ClockInterface
{
    public function __construct(
        private int $timestamp,
    ) {}

    public function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . $this->timestamp);
    }
}
