<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Contract\Resilience\RateLimitDecision;
use KaririCode\Contract\Resilience\RateLimiter;

/** A fixed quota per key with no window: enough to drive the login layer in tests. */
final class InMemoryRateLimiter implements RateLimiter
{
    /** @var array<string, int> */
    public array $used = [];

    public function __construct(private readonly int $limit) {}

    #[\Override]
    public function attempt(string $key, int $cost = 1): RateLimitDecision
    {
        $allowed = ($this->used[$key] ?? 0) + $cost <= $this->limit;
        if ($allowed) {
            $this->used[$key] = ($this->used[$key] ?? 0) + $cost;
        }

        return $this->decision($key, $allowed);
    }

    #[\Override]
    public function peek(string $key): RateLimitDecision
    {
        return $this->decision($key, ($this->used[$key] ?? 0) + 1 <= $this->limit);
    }

    #[\Override]
    public function reset(string $key): void
    {
        unset($this->used[$key]);
    }

    private function decision(string $key, bool $allowed): RateLimitDecision
    {
        return new FixedDecision(
            allowed: $allowed,
            limit: $this->limit,
            remaining: $this->limit - ($this->used[$key] ?? 0),
            retryAfter: $allowed ? 0 : 60,
            resetAfter: 60,
        );
    }
}
