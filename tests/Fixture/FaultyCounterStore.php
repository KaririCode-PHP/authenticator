<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\CounterStore;
use Psr\Clock\ClockInterface;

/** A store that keeps every rule but the one of its fault. */
final class FaultyCounterStore implements CounterStore
{
    /** @var array<string, int> */
    private array $firstExpiry = [];

    public function __construct(private readonly CounterStore $store, private readonly ClockInterface $clock, private readonly string $fault) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $before = $this->store->get($this->key($key));
        $by = $this->fault === 'stops at zero' ? max($by, -$before) : $by;
        $after = $this->store->increment(key: $this->key($key), by: $by, ttlSeconds: $this->lifetime($key, $ttlSeconds));

        return $this->fault === 'answers the old value' ? $before : $after;
    }

    #[\Override]
    public function get(string $key): int
    {
        $value = $this->store->get($this->key($key));

        return $value === 0 && $this->fault === 'reads -1 for nothing' ? -1 : $value;
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        if ($this->fault === 'adds where it puts') {
            $value += $this->store->get($this->key($key));
        }

        $this->store->put(key: $this->key($key), value: $value, ttlSeconds: $this->lifetime($key, $ttlSeconds));
    }

    #[\Override]
    public function delete(string $key): void
    {
        if ($this->fault !== 'deletes nothing') {
            $this->store->delete($this->key($key));
            unset($this->firstExpiry[$key]);
        }
    }

    private function key(string $key): string
    {
        return match ($this->fault) {
            'ignores the case' => strtolower($key),
            'trims' => trim($key),
            'ignores accents' => str_replace('á', 'a', $key),
            'cuts' => substr($key, 0, 255),
            default => $key,
        };
    }

    private function lifetime(string $key, int $seconds): int
    {
        $now = $this->clock->now()->getTimestamp();
        $this->firstExpiry[$key] ??= $now + $seconds;

        return match ($this->fault) {
            'reads a long lifetime as a date' => $seconds > 2_592_000 ? $seconds - $now : $seconds,
            'expires early' => $seconds - 1,
            'never expires' => $seconds + 1_000,
            'keeps the first expiry' => $this->firstExpiry[$key] - $now,
            default => $seconds,
        };
    }
}
