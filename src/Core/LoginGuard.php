<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
use KaririCode\Authenticator\Contract\ReservingLockoutPolicy;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Security\ClientNetwork;
use KaririCode\Authenticator\Core\Security\CredentialStuffingDetector;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use KaririCode\Contract\Resilience\RateLimitDecision;
use KaririCode\Contract\Resilience\RateLimiter;

/**
 * Throttles password guessing before any credential is checked: per
 * address, per principal, against credential stuffing, and with account
 * lockout.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the limiters, the lockout policy and the
 * stuffing detector are injected; their limits are the application's.
 *
 * Spec v4.3.3: final service. attempt() runs the check of a credential
 * between the refusal and the record of its outcome. refusal() only reads the
 * limiters; failed() charges them and answers with the lock a failure starts.
 * With a {@see ReservingLockoutPolicy}, as AccountLockout is, attempts made at
 * once count before the first of them has failed. A RateLimiter cannot give
 * back what it charged, so the limiters are charged after the check, and
 * attempts made at once from one address can pass the address limiter. A
 * success resets the principal's limiter and lockout but never the address
 * limiter: one known password would otherwise clear the way for guessing every
 * other account from the same address. Limiter keys carry SHA-256 digests, so
 * no principal appears in the counter store. An IPv6 client counts by its /64
 * ({@see ClientNetwork}).
 *
 * Preconditions: principals arrive normalized; an empty address skips the
 * address checks.
 *
 * Thread-safety: immutable; the limiters and the policy carry the
 * concurrency.
 *
 * Side effects: limiter, lockout and detector writes.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\LoginGuard;
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 * use KaririCode\Authenticator\Exception\LoginDeniedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 * use KaririCode\Contract\Resilience\RateLimitDecision;
 * use KaririCode\Contract\Resilience\RateLimiter;
 *
 * $unlimited = new class () implements RateLimiter {
 *     public function attempt(string $key, int $cost = 1): RateLimitDecision
 *     {
 *         return $this->peek($key);
 *     }
 *
 *     public function peek(string $key): RateLimitDecision
 *     {
 *         return new class () implements RateLimitDecision {
 *             public bool $allowed = true;
 *             public int $limit = 10;
 *             public int $remaining = 9;
 *             public int $retryAfter = 0;
 *             public int $resetAfter = 0;
 *         };
 *     }
 *
 *     public function reset(string $key): void {}
 * };
 * $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1));
 * $guard = new LoginGuard($unlimited, $unlimited, $lockout);
 *
 * $wrongPassword = static fn(): LoginResult => LoginResult::failed(LoginDeniedException::invalidCredentials());
 * $first = $guard->attempt('ana@example.com', '203.0.113.7', $wrongPassword);
 *
 * assert($first->status === LoginStatus::AccountLocked);   // the failure that locks answers with the lock
 * assert($guard->refusal('ana@example.com', '203.0.113.7')?->status === LoginStatus::AccountLocked);
 * ```
 *
 * References: ADR-012, ADR-016; NIST SP 800-63B-4 §3.2.2 (rate limiting); OWASP
 * Authentication Cheat Sheet (protect against automated attacks).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final readonly class LoginGuard
{
    public function __construct(
        private RateLimiter $addresses,
        private RateLimiter $principals,
        private AccountLockoutPolicy $lockout,
        private ?CredentialStuffingDetector $stuffing = null,
    ) {}

    /**
     * Runs $check unless the attempt is refused, and records how it ended: only LoginStatus::Failed is charged.
     *
     * @param \Closure(): LoginResult $check
     */
    public function attempt(string $principal, string $ipAddress, \Closure $check): LoginResult
    {
        $refusal = $this->refusal($principal, $ipAddress);
        if ($refusal !== null) {
            return $refusal;
        }

        $recorded = fn(): LoginResult => $this->recorded(principal: $principal, ipAddress: $ipAddress, result: $check());

        return $this->lockout instanceof ReservingLockoutPolicy
            ? $this->lockout->attempt($principal, $recorded) ?? LoginResult::rateLimited(RateLimitExceededException::atOnce())
            : $recorded();
    }

    /** The answer that refuses an attempt before any credential is checked; null lets it through. */
    public function refusal(string $principal, string $ipAddress): ?LoginResult
    {
        foreach ($this->decisions($principal, $ipAddress) as $decision) {
            if (!$decision->allowed) {
                return LoginResult::rateLimited(RateLimitExceededException::login($decision->retryAfter));
            }
        }

        $lockedUntil = $this->lockout->lockedUntil($principal);

        return $lockedUntil === null ? null : LoginResult::accountLocked(AccountTemporarilyLockedException::until($lockedUntil));
    }

    /** Charges a failed attempt; the answer is the lock it started, or the failure as given. */
    public function failed(string $principal, string $ipAddress, LoginResult $failure): LoginResult
    {
        if ($ipAddress !== '') {
            $this->addresses->attempt(self::key('address', ClientNetwork::of($ipAddress)));
            $this->stuffing?->recordAttempt($ipAddress, $principal);
        }

        $this->principals->attempt(self::key('principal', $principal));
        $lockedUntil = $this->lockout->recordFailure($principal);

        return $lockedUntil === null ? $failure : LoginResult::accountLocked(AccountTemporarilyLockedException::until($lockedUntil));
    }

    public function succeeded(string $principal): void
    {
        $this->principals->reset(self::key('principal', $principal));
        $this->lockout->reset($principal);
    }

    private function recorded(string $principal, string $ipAddress, LoginResult $result): LoginResult
    {
        if ($result->identity !== null) {
            $this->succeeded($principal);
        }

        return $result->status === LoginStatus::Failed ? $this->failed(principal: $principal, ipAddress: $ipAddress, failure: $result) : $result;
    }

    /**
     * @return \Generator<int, RateLimitDecision>
     */
    private function decisions(string $principal, string $ipAddress): \Generator
    {
        if ($ipAddress !== '') {
            yield $this->addresses->peek(self::key('address', ClientNetwork::of($ipAddress)));
        }

        yield $this->principals->peek(self::key('principal', $principal));

        $stuffing = $this->stuffing?->decision($ipAddress);
        if ($stuffing !== null) {
            yield $stuffing;
        }
    }

    private static function key(string $kind, string $value): string
    {
        return 'auth.login.' . $kind . '.' . hash('sha256', $value);
    }
}
