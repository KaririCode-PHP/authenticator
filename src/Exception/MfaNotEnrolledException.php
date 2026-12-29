<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A second-factor check for an account without an enrolled factor.
 *
 * ARFA 1.3 P5 (Continuous Observability): a system state, not the fault of
 * the user, with a code of its own.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Unauthenticated; code 8864 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\MfaNotEnrolledException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $second = new SecondFactor(
 *     new MfaProviders(new class implements MfaProvider {
 *         public function method(): MfaMethod { return MfaMethod::Totp; }
 *         public function isEnrolled(string $subject): bool { return true; }
 *         public function challenge(string $subject): void {}
 *         public function verify(string $subject, string $code): bool { return true; }
 *     }),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout(new InMemoryCounterStore()),
 * );
 * $token = $second->begin(new Identity('u-42', AuthenticationScheme::Password))->challengeToken;
 *
 * $failure = $second->complete($token, MfaMethod::Sms, '123456')->failure;   // no SMS factor
 *
 * assert($failure instanceof MfaNotEnrolledException);
 * assert($failure->getCode() === 8864);
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; OWASP Multifactor Authentication
 * Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class MfaNotEnrolledException extends MfaFailedException implements Unauthenticated
{
    public const int CODE = 8864;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function forAccount(): self
    {
        return new self('No second factor is enrolled for the account');
    }
}
