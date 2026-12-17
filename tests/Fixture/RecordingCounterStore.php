<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use Psr\Clock\ClockInterface;

/** An in-memory store that records every key it is asked about. */
final class RecordingCounterStore implements CounterStore
{
    /** @var list<string> */
    public array $keys = [];

    /** @var list<int> lifetimes given to increment() and put() */
    public array $ttls = [];

    private InMemoryCounterStore $store;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->store = new InMemoryCounterStore($clock);
    }

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $this->keys[] = $key;
        $this->ttls[] = $ttlSeconds;

        return $this->store->increment($key, $by, $ttlSeconds);
    }

    #[\Override]
    public function get(string $key): int
    {
        $this->keys[] = $key;

        return $this->store->get($key);
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $this->keys[] = $key;
        $this->ttls[] = $ttlSeconds;
        $this->store->put($key, $value, $ttlSeconds);
    }

    #[\Override]
    public function delete(string $key): void
    {
        $this->keys[] = $key;
        $this->store->delete($key);
    }
}
