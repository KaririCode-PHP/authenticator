<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login whose principal has no account.
 *
 * ARFA 1.3 P5 (Continuous Observability): the audit log tells it from a wrong
 * password; a client gets the same answer for both.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Unauthenticated; code 8802 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $social->complete($pending, $code, $state);
 *     $result->failure; // AccountNotFoundException 8802 when the identity links to no account
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class AccountNotFoundException extends LoginFailedException implements Unauthenticated
{
    public const int CODE = 8802;

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    public static function forPrincipal(): self
    {
        return new self('Login failed: no account for the principal');
    }
}
