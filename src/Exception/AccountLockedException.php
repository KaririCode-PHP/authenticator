<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A login refused because the account is locked after repeated failures: a
 * category with a class for a lock that ends by itself and one for a lock an
 * administrator lifts.
 *
 * ARFA 1.3 P5 (Continuous Observability): the class tells a temporary lock
 * from a permanent one, and the unlock instant travels with it as
 * `$lockedUntil`.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8810–8819; each implements Unauthenticated, so an edge
 * answers it like any refused login and a lock does not tell a caller that
 * the account exists (ADR-013).
 *
 * Preconditions: `$lockedUntil` is null only for a permanent lock.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\MfaProvider;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Core\SecondFactor;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 * use KaririCode\Authenticator\Exception\AccountLockedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 *
 * $second = new SecondFactor(
 *     new MfaProviders(new class implements MfaProvider {
 *         public function method(): MfaMethod { return MfaMethod::Totp; }
 *         public function isEnrolled(string $subject): bool { return true; }
 *         public function challenge(string $subject): void {}
 *         public function verify(string $subject, string $code): bool { return false; }
 *     }),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1)),
 * );
 * $token = $second->begin(new Identity('u-42', AuthenticationScheme::Password))->challengeToken;
 *
 * $failure = $second->complete($token, MfaMethod::Totp, '000000')->failure;
 *
 * assert($failure instanceof AccountLockedException);   // temporary or permanent
 * assert($failure->lockedUntil !== null);
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; NIST SP 800-63B-4 §3.2.2 (rate
 * limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
abstract class AccountLockedException extends AuthenticatorException
{
    /** The instant the lock ends; null for a lock an administrator lifts. */
    public protected(set) ?\DateTimeImmutable $lockedUntil = null;

    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
