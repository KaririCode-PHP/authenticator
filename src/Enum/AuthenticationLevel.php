<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * How strongly a login proved who the user is, ordered from weakest.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): levels compare by value, so
 * a step-up check is one comparison.
 *
 * Spec v4.3.3: int-backed enum; the value is the order, not a code.
 *
 * Preconditions: none.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\AuthenticationLevel;
 *
 * assert(AuthenticationLevel::Mfa->satisfies(AuthenticationLevel::Password));
 * assert(!AuthenticationLevel::Remembered->satisfies(AuthenticationLevel::Password));
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §2 (authenticator assurance
 * levels).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 *
 * @api
 */
enum AuthenticationLevel: int
{
    case Anonymous = 0;
    case Remembered = 1;
    case Password = 2;
    case Mfa = 3;
    case Hardware = 4;

    public function satisfies(self $required): bool
    {
        return $this->value >= $required->value;
    }
}
