<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Locks an account after repeated failed logins, for a time that grows with
 * every further failure.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; the login orchestrator asks
 * it before checking credentials and tells it the outcome after.
 *
 * Spec v4.3.3: contract. The key is the normalized principal the user typed,
 * not the account's subject, so a principal without an account locks like
 * one with an account and the lock reveals nothing. Asked before and told
 * after, it does not see the attempts that are made at once: implement
 * {@see ReservingLockoutPolicy} for those.
 *
 * Preconditions: keys are normalized the same way on every call.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: recordFailure() and reset() write to the backing store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 *
 * $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 3));
 *
 * assert($lockout->recordFailure('ana@example.com') === null);
 * assert($lockout->recordFailure('ana@example.com') === null);
 * assert($lockout->recordFailure('ana@example.com') !== null);   // third failure locks
 * assert($lockout->lockedUntil('ana@example.com') !== null);
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.2.2 (rate limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
interface AccountLockoutPolicy
{
    /** When the lock on the account ends, or null when it is not locked. */
    public function lockedUntil(string $account): ?\DateTimeImmutable;

    /** Counts a failed login; returns the end of the lock it started, or null. */
    public function recordFailure(string $account): ?\DateTimeImmutable;

    /** Forgets the failures, after a successful login. */
    public function reset(string $account): void;
}
