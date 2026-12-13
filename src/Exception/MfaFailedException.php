<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A second-factor check that did not pass.
 *
 * ARFA 1.3 P5 (Continuous Observability): a wrong code and a missing
 * enrolment have separate codes; the second is a system state, not the
 * user's fault. Too many wrong codes lock the second factor, reported as
 * AccountLockedException.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8860–8869.
 *
 * Preconditions: messages never contain the submitted code.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result->failure?->getCode(); // 8860 for a wrong or replayed code
 *
 * Family Unauthenticated (ADR-013).
 *
 * References: ADR-012, ADR-013; RFC 6238; OWASP Multifactor Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class MfaFailedException extends AuthenticatorException implements Unauthenticated
{
    public const int INVALID_CODE = 8860;
    public const int NOT_ENROLLED = 8864;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function invalidCode(): self
    {
        return new self('The verification code is wrong or was already used', self::INVALID_CODE);
    }

    public static function notEnrolled(): self
    {
        return new self('No second factor is enrolled for the account', self::NOT_ENROLLED);
    }
}
