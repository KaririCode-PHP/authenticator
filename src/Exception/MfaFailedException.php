<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A second-factor check that did not pass.
 *
 * ARFA 1.3 P5 (Continuous Observability): a wrong code, an expired code, too
 * many attempts, exhausted backup codes and a missing enrolment each have a
 * code; the last one is a system state, not the user's fault.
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
 * References: ADR-012; RFC 6238; OWASP Multifactor Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 */
final class MfaFailedException extends AuthenticatorException
{
    public const int INVALID_CODE = 8860;
    public const int CODE_EXPIRED = 8861;
    public const int TOO_MANY_ATTEMPTS = 8862;
    public const int BACKUP_CODES_EXHAUSTED = 8863;
    public const int NOT_ENROLLED = 8864;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function invalidCode(): self
    {
        return new self('The verification code is wrong or was already used', self::INVALID_CODE);
    }

    public static function codeExpired(): self
    {
        return new self('The verification code expired', self::CODE_EXPIRED);
    }

    public static function tooManyAttempts(): self
    {
        return new self('Too many verification attempts; the challenge is closed', self::TOO_MANY_ATTEMPTS);
    }

    public static function backupCodesExhausted(): self
    {
        return new self('Every backup code was used; enrol again', self::BACKUP_CODES_EXHAUSTED);
    }

    public static function notEnrolled(): self
    {
        return new self('No second factor is enrolled for the account', self::NOT_ENROLLED);
    }
}
