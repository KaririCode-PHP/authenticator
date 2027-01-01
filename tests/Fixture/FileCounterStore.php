<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\CounterStore;

/** One number in a file: read, and then written, unless a lock keeps the two together. */
final readonly class FileCounterStore implements CounterStore
{
    public function __construct(private CounterStore $store, private string $file, private bool $locks) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        if (!str_ends_with($key, '.shared')) {
            return $this->store->increment(key: $key, by: $by, ttlSeconds: $ttlSeconds);
        }

        $file = fopen($this->file, 'c+b');
        \assert($file !== false);

        if ($this->locks) {
            flock($file, LOCK_EX);
        }

        $value = (int) fgets($file) + $by;
        usleep(20);
        rewind($file);
        fwrite($file, str_pad((string) $value, 9) . "\n");
        fclose($file);

        return $value;
    }

    #[\Override]
    public function get(string $key): int
    {
        return $this->store->get($key);
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $this->store->put(key: $key, value: $value, ttlSeconds: $ttlSeconds);
    }

    #[\Override]
    public function delete(string $key): void
    {
        $this->store->delete($key);
    }
}
