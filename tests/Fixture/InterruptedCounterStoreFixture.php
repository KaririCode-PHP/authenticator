<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\CounterStore;

/** A store in which another process runs just before one call of this one; $calls counts the calls of this one. */
final class InterruptedCounterStoreFixture implements CounterStore
{
    public int $calls = 0;

    /** @param \Closure(): mixed $other */
    public function __construct(private readonly CounterStore $store, private readonly int $before, private readonly \Closure $other) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $this->interrupt();

        return $this->store->increment($key, $by, $ttlSeconds);
    }

    #[\Override]
    public function get(string $key): int
    {
        $this->interrupt();

        return $this->store->get($key);
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $this->interrupt();
        $this->store->put($key, $value, $ttlSeconds);
    }

    #[\Override]
    public function delete(string $key): void
    {
        $this->interrupt();
        $this->store->delete($key);
    }

    private function interrupt(): void
    {
        if (++$this->calls === $this->before) {
            ($this->other)();
        }
    }
}
