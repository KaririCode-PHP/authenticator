<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login context, such as a pending second factor, that expired before it
 * was completed.
 *
 * ARFA 1.3 P5 (Continuous Observability): its own code, so the audit log
 * needs no message parsing.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Unauthenticated; code 8803 (`CODE`).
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
 * use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Core\SecondFactor;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 * use KaririCode\Authenticator\Exception\LoginContextExpiredException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $second = new SecondFactor(
 *     new MfaProviders(),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout(new InMemoryCounterStore()),
 * );
 *
 * // the challenge is unknown here: it expired or was already redeemed
 * $failure = $second->complete('kmc_expired', MfaMethod::Totp, '123456')->failure;
 *
 * assert($failure instanceof LoginContextExpiredException);
 * assert($failure->getCode() === 8803);
 * ```
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Multifactor
 * Authentication Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class LoginContextExpiredException extends LoginFailedException implements Unauthenticated
{
    public const int CODE = 8803;

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    public static function mustRestart(): self
    {
        return new self('The login context expired and must be started again');
    }
}
