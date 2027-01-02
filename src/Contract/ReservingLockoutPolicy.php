<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\LoginResult;

/**
 * A lockout policy that also holds for attempts made at once.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port, optional beside
 * {@see AccountLockoutPolicy}; LoginGuard and SecondFactor use it when the
 * policy implements it.
 *
 * Spec v4.3.3: contract. A lock that is read before the check and written
 * after it lets every request through that arrives before the first failure
 * is recorded. attempt() reserves a check first: an account has as many at
 * once as it has failures left before its next lock, and one when none is
 * left. A refused attempt is no failure, and an outcome that records none
 * gives the reservation back, so neither right logins nor a provider that is
 * down lock an account.
 *
 * Preconditions: $check records its failure, or resets the account, before it
 * returns; the reservation is atomic across processes, and one that a dead
 * process left ends by itself.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: attempt() writes to the backing store, and runs $check.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Exception\LoginDeniedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 *
 * $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1));
 * $wrong = LoginResult::failed(LoginDeniedException::invalidCredentials());
 *
 * $answer = $lockout->attempt('ana@example.com', static function () use ($lockout, $wrong): LoginResult {
 *     // A second request for the account, while the first is checked.
 *     assert($lockout->attempt('ana@example.com', static fn(): LoginResult => $wrong) === null);
 *     $lockout->recordFailure('ana@example.com');
 *
 *     return $wrong;
 * });
 *
 * assert($answer === $wrong && $lockout->lockedUntil('ana@example.com') !== null);
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.2.2 (rate limiting); CWE-367
 * (time-of-check time-of-use).
 *
 * @see https://cwe.mitre.org/data/definitions/367.html
 *
 * @api
 */
interface ReservingLockoutPolicy extends AccountLockoutPolicy
{
    /**
     * Runs $check with a check of the account reserved for it; null, without running it, when none is left.
     *
     * @param \Closure(): LoginResult $check
     */
    public function attempt(string $account, \Closure $check): ?LoginResult;
}
