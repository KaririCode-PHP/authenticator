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
 * Preconditions: one process; expired entries are dropped when read and every
 * 100 writes, so memory stays proportional to the live ones.
 *
 * Thread-safety: not for concurrent use across threads or processes.
 *
 * Side effects: mutates its own entries.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $counters = new InMemoryCounterStore();
 * $counters->increment('orders.u-42', 1, ttlSeconds: 60);
 *
 * assert($counters->increment('orders.u-42', 2, ttlSeconds: 60) === 3);
 *
 * $counters->delete('orders.u-42');
 * assert($counters->get('orders.u-42') === 0);
 * ```
 *
 * References: ADR-012, ADR-016.
 *
 * @see https://www.php-fig.org/psr/psr-20/
 *
 * @api
 */
final class InMemoryCounterStore implements CounterStore
{
    private const int CLEANUP_INTERVAL = 100;

    /** @var array<string, array{int, int}> value and expiry (Unix seconds) per key */
    private array $entries = [];

    private int $writesSinceCleanup = 0;

    public function __construct(private readonly ?ClockInterface $clock = null) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $value = $this->get($key) + $by;
        $this->put(key: $key, value: $value, ttlSeconds: $ttlSeconds);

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
        $now = $this->now();
        if (++$this->writesSinceCleanup >= self::CLEANUP_INTERVAL) {
            $this->writesSinceCleanup = 0;
            $this->entries = array_filter($this->entries, static fn(array $entry): bool => $entry[1] > $now);
        }

        $this->entries[$key] = [$value, $now + $ttlSeconds];
    }

    /** Entries currently held, expired ones included until the next cleanup. */
    public function size(): int
    {
        return count($this->entries);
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
