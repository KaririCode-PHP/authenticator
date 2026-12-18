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
 *     $result = $orchestrator->completeMfa($challenge, MfaMethod::Totp, $replayedCode, $context);
 *     $result->failure; // InvalidMfaCodeException 8860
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
