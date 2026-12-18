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
 *     $result = $orchestrator->completeMfa($challenge, MfaMethod::Totp, '123456', $context);
 *     $result->failure; // MfaNotEnrolledException 8864 when the account has no TOTP secret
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
