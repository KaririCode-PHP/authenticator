<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\InvalidPolicyException;

/**
 * The rules a new password must meet, as NIST SP 800-63B-4 sets them.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated once at
 * construction; the enforcer only reads it.
 *
 * Spec v4.3.3: Value Object (`final readonly`). NIST asks for at least 15
 * characters when the password is the only factor and at least 8 when a
 * second factor always follows, a maximum of at least 64, a blocklist check
 * and no composition rules; this policy has nothing to switch composition
 * rules on.
 *
 * Preconditions: 8 <= minimum <= maximum; maximum >= 64.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\ValueObject\PasswordPolicy;
 *
 * $single = PasswordPolicy::singleFactor();
 * $paired = PasswordPolicy::withSecondFactor();
 *
 * assert($single->minimumLength === 15 && $paired->minimumLength === 8);
 * assert($single->maximumLength === 64 && $paired->checkBreached);
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.1.1.2 (password verifiers).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
final readonly class PasswordPolicy
{
    public function __construct(
        public int $minimumLength = 15,
        public int $maximumLength = 64,
        public bool $checkBreached = true,
    ) {
        if ($minimumLength < 8) {
            throw InvalidPolicyException::belowMinimum(policy: 'PasswordPolicy', setting: 'minimum length', minimum: 8);
        }

        if ($maximumLength < 64) {
            throw InvalidPolicyException::belowMinimum(policy: 'PasswordPolicy', setting: 'maximum length', minimum: 64);
        }

        if ($minimumLength > $maximumLength) {
            throw InvalidPolicyException::passwordLengthsOutOfOrder();
        }
    }

    /** At least 15 characters: the password is the only factor. */
    public static function singleFactor(): self
    {
        return new self();
    }

    /** At least 8 characters: a second factor always follows the password. */
    public static function withSecondFactor(): self
    {
        return new self(minimumLength: 8);
    }
}
