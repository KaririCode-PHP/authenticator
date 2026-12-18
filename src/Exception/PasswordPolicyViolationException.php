<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Validation;

/**
 * A new password that breaks the length or context-word rules of the
 * password policy.
 *
 * ARFA 1.3 P5 (Continuous Observability): the violations are listed for the
 * form that asked for the password.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message and the violations never contain the password; the edge answers
 * 422.
 * Family Validation; code 8890 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $enforcer->enforce('short');
 *     // PasswordPolicyViolationException 8890; $e->violations === ['at least 15 characters']
 *
 * References: ADR-012, ADR-014, ADR-015; NIST SP 800-63B-4 §3.1.1.2.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/passwords/
 *
 * @api
 */
final class PasswordPolicyViolationException extends PasswordRejectedException implements Validation
{
    public const int CODE = 8890;

    /**
     * @param list<string> $violations
     */
    private function __construct(string $message, array $violations, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, violations: $violations, previous: $previous);
    }

    /**
     * @param non-empty-list<string> $violations
     */
    public static function violations(array $violations): self
    {
        return new self(message: 'The password does not meet the policy', violations: $violations);
    }
}
