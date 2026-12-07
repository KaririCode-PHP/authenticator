<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Contract\Resilience\RateLimitDecision;

/** A readonly class satisfies the contract's `{ get; }` properties without hooks. */
final readonly class FixedDecision implements RateLimitDecision
{
    public function __construct(
        public bool $allowed,
        public int $limit,
        public int $remaining,
        public int $retryAfter,
        public int $resetAfter,
    ) {}
}
