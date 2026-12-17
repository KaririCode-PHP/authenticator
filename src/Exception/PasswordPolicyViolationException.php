<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Validation;

/**
 * A new password that the password policy refuses.
 *
 * ARFA 1.3 P5 (Continuous Observability): the violations are listed for the
 * form that asked for the password; the code says which rule failed.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8890–8899;
 * family Validation (the edge answers 422).
 *
 * Preconditions: the message and the violations never contain the password.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     try {
 *         $policy->enforce($password);
 *     } catch (PasswordPolicyViolationException $e) {
 *         $e->violations; // ['at least 12 characters', …]
 *     }
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.1.1.2.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
final class PasswordPolicyViolationException extends AuthenticatorException implements Validation
{
    public const int VIOLATIONS = 8890;
    public const int BREACHED = 8891;
    public const int BREACH_CHECK_UNAVAILABLE = 8892;

    /**
     * @param list<string> $violations
     */
    private function __construct(string $message, int $code, public readonly array $violations, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }

    /**
     * @param non-empty-list<string> $violations
     */
    public static function violations(array $violations): self
    {
        return new self(message: 'The password does not meet the policy', code: self::VIOLATIONS, violations: $violations);
    }

    public static function breached(): self
    {
        return new self(
            message: 'The password appears in a known data breach',
            code: self::BREACHED,
            violations: ['the password appears in a known data breach'],
        );
    }

    public static function breachCheckUnavailable(?\Throwable $previous = null): self
    {
        return new self(
            message: 'The breach check is unavailable; the password cannot be accepted now',
            code: self::BREACH_CHECK_UNAVAILABLE,
            violations: ['the password could not be checked; try again later'],
            previous: $previous,
        );
    }
}
