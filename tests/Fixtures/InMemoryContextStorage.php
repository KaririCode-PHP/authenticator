<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Contract\Context\ContextStorage;

/**
 * One-request ContextStorage for the tests (the runtime provides the real
 * one per request, coroutine or fiber).
 */
final class InMemoryContextStorage implements ContextStorage
{
    /** @var array<class-string, object> */
    private array $slots = [];

    public function store(string $type, object $value): void
    {
        $this->slots[$type] = $value;
    }

    public function find(string $type): ?object
    {
        $value = $this->slots[$type] ?? null;

        return $value instanceof $type ? $value : null;
    }

    public function clear(): void
    {
        $this->slots = [];
    }
}
