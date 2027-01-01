<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Validator\CounterReplayGuard;

/** A guard over a store with a fault, or with one of its own. */
final readonly class FaultyReplayGuard implements ReplayGuard
{
    private CounterReplayGuard $guard;

    public function __construct(FaultyCounterStore $store, private string $fault)
    {
        $this->guard = new CounterReplayGuard($store);
    }

    #[\Override]
    public function consume(string $jti, int $ttl): bool
    {
        return match ($this->fault) {
            'accepts everything' => true,
            'ignores the case' => $this->guard->consume(strtolower($jti), $ttl),
            default => $this->guard->consume($jti, $ttl),
        };
    }
}
