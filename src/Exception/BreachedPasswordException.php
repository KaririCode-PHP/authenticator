<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Validation;

/**
 * A new password that appears in a known data breach.
 *
 * ARFA 1.3 P5 (Continuous Observability): its own code, apart from the length
 * and character rules.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never contains the password.
 * Family Validation; code 8891 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $enforcer->enforce('correct horse battery staple');
 *     // BreachedPasswordException 8891 when the breach list holds it
 *
 * References: ADR-012, ADR-014, ADR-015; NIST SP 800-63B-4 §3.1.1.2; Have I
 * Been Pwned (Pwned Passwords).
 *
 * @see https://haveibeenpwned.com/API/v3#PwnedPasswords
 *
 * @api
 */
final class BreachedPasswordException extends PasswordRejectedException implements Validation
{
    public const int CODE = 8891;

    /**
     * @param list<string> $violations
     */
    private function __construct(string $message, array $violations, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, violations: $violations, previous: $previous);
    }

    public static function found(): self
    {
        return new self(
            message: 'The password appears in a known data breach',
            violations: ['the password appears in a known data breach'],
        );
    }
}
