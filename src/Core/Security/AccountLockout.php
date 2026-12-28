<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\ValueObject\LockoutPolicy;
use Psr\Clock\ClockInterface;

/**
 * Locks an account with exponential backoff after repeated failed logins.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the counters and the clock are
 * injected; the account key is hashed, so no principal reaches the store.
 *
 * Spec v4.3.3: final service over {@see CounterStore}. The failure count
 * grows atomically; the lock is the instant it ends, stored as an integer
 * with the lock's own lifetime, so an expired lock disappears by itself.
 *
 * Preconditions: keys are normalized principals (see the contract).
 *
 * Thread-safety: immutable; the store carries the concurrency.
 *
 * Side effects: writes counters through the store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 *
 * $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1));
 *
 * $until = $lockout->recordFailure('ana@example.com');
 * assert($until !== null && $until > new DateTimeImmutable());
 *
 * $lockout->reset('ana@example.com');
 * assert($lockout->lockedUntil('ana@example.com') === null);
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.2.2; CWE-307.
 *
 * @see https://cwe.mitre.org/data/definitions/307.html
 *
 * @api
 */
final readonly class AccountLockout implements AccountLockoutPolicy
{
    public function __construct(
        private CounterStore $counters,
        private LockoutPolicy $policy = new LockoutPolicy(),
        private ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function lockedUntil(string $account): ?\DateTimeImmutable
    {
        $until = $this->counters->get(self::key('lock', $account));

        return $until > $this->now()->getTimestamp() ? new \DateTimeImmutable('@' . $until) : null;
    }

    #[\Override]
    public function recordFailure(string $account): ?\DateTimeImmutable
    {
        $failures = $this->counters->increment(key: self::key('failures', $account), by: 1, ttlSeconds: $this->policy->windowSeconds);
        $seconds = $this->policy->lockSeconds($failures);
        if ($seconds === 0) {
            return null;
        }

        $until = $this->now()->getTimestamp() + $seconds;
        $this->counters->put(key: self::key('lock', $account), value: $until, ttlSeconds: $seconds);

        return new \DateTimeImmutable('@' . $until);
    }

    #[\Override]
    public function reset(string $account): void
    {
        $this->counters->delete(self::key('failures', $account));
        $this->counters->delete(self::key('lock', $account));
    }

    private static function key(string $kind, string $account): string
    {
        return 'auth.lockout.' . $kind . '.' . hash('sha256', $account);
    }

    private function now(): \DateTimeImmutable
    {
        return $this->clock?->now() ?? new \DateTimeImmutable();
    }
}
