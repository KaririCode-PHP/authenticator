<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused because repeated failures locked the account for a while.
 *
 * ARFA 1.3 P5 (Continuous Observability): the unlock instant travels with it
 * as `$lockedUntil`.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * An edge answers it like any refused login, so a lock does not tell a caller
 * that the account exists.
 * Family Unauthenticated; code 8810 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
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
 * use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class implements ClockInterface {
 *     public function now(): DateTimeImmutable { return new DateTimeImmutable('2027-01-04 10:00'); }
 * };
 * $policy = new LockoutPolicy(threshold: 1);
 * $second = new SecondFactor(
 *     new MfaProviders(new class implements MfaProvider {
 *         public function method(): MfaMethod { return MfaMethod::Totp; }
 *         public function isEnrolled(string $subject): bool { return true; }
 *         public function challenge(string $subject): void {}
 *         public function verify(string $subject, string $code): bool { return false; }
 *     }),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage($clock), clock: $clock),
 *     new AccountLockout(new InMemoryCounterStore($clock), $policy, $clock),
 * );
 * $token = $second->begin(new Identity('u-42', AuthenticationScheme::Password))->challengeToken;
 *
 * $failure = $second->complete($token, MfaMethod::Totp, '000000')->failure;
 *
 * assert($failure instanceof AccountTemporarilyLockedException);
 * assert($failure->lockedUntil->format('H:i:s') === '10:00:01');
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; NIST SP 800-63B-4 §3.2.2 (rate
 * limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final class AccountTemporarilyLockedException extends AccountLockedException implements Unauthenticated
{
    public const int CODE = 8810;

    private function __construct(string $message, \DateTimeImmutable $lockedUntil)
    {
        parent::__construct($message, self::CODE);
        $this->lockedUntil = $lockedUntil;
    }

    public static function until(\DateTimeImmutable $until): self
    {
        return new self(
            message: sprintf('The account is locked until %s', $until->format(\DateTimeInterface::ATOM)),
            lockedUntil: $until,
        );
    }
}
