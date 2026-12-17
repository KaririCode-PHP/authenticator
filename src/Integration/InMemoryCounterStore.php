<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\CounterStore;
use Psr\Clock\ClockInterface;

/**
 * Counters kept in the memory of one process, for tests, CLI tools and
 * single-process servers.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the clock is injected, so expiry is
 * testable without sleeping.
 *
 * Spec v4.3.3: final adapter with instance state (no static state). Several
 * processes need a shared store such as {@see RedisCounterStore}: counters
 * kept here are invisible to the others.
 *
 * Preconditions: one process; entries are dropped when read after expiry.
 *
 * Thread-safety: not for concurrent use across threads or processes.
 *
 * Side effects: mutates its own entries.
 *
 * Example:
 *
 *     $counters = new InMemoryCounterStore();
 *     $counters->increment('k', 1, 60); // 1
 *
 * References: ADR-012.
 *
 * @see https://www.php-fig.org/psr/psr-20/
 *
 * @api
 */
final class InMemoryCounterStore implements CounterStore
{
    /** @var array<string, array{int, int}> value and expiry (Unix seconds) per key */
    private array $entries = [];

    public function __construct(private readonly ?ClockInterface $clock = null) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $value = $this->get($key) + $by;
        $this->entries[$key] = [$value, $this->now() + $ttlSeconds];

        return $value;
    }

    #[\Override]
    public function get(string $key): int
    {
        $entry = $this->entries[$key] ?? null;
        if ($entry === null || $entry[1] <= $this->now()) {
            unset($this->entries[$key]);

            return 0;
        }

        return $entry[0];
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $this->entries[$key] = [$value, $this->now() + $ttlSeconds];
    }

    #[\Override]
    public function delete(string $key): void
    {
        unset($this->entries[$key]);
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }
}
