<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A second-factor code that is wrong or was already used.
 *
 * ARFA 1.3 P5 (Continuous Observability): too many wrong codes lock the
 * second factor (AccountTemporarilyLockedException).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never contains the submitted code.
 * Family Unauthenticated; code 8860 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\InvalidMfaCodeException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $second = new SecondFactor(
 *     new MfaProviders(new class implements MfaProvider {
 *         public function method(): MfaMethod { return MfaMethod::Totp; }
 *         public function isEnrolled(string $subject): bool { return true; }
 *         public function challenge(string $subject): void {}
 *         public function verify(string $subject, string $code): bool { return $code === '123456'; }
 *     }),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout(new InMemoryCounterStore()),
 * );
 * $token = $second->begin(new Identity('u-42', AuthenticationScheme::Password))->challengeToken;
 *
 * $result = $second->complete($token, MfaMethod::Totp, '000000');
 *
 * assert($result->failure instanceof InvalidMfaCodeException);
 * assert($result->failure->getCode() === 8860);
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; RFC 6238 §5.2; OWASP Multifactor
 * Authentication Cheat Sheet.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238#section-5.2
 *
 * @api
 */
final class InvalidMfaCodeException extends MfaFailedException implements Unauthenticated
{
    public const int CODE = 8860;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function rejected(): self
    {
        return new self('The verification code is wrong or was already used');
    }
}
