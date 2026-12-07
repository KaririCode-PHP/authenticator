<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A server-side session that reached its idle or absolute lifetime.
 *
 * ARFA 1.3 P5 (Continuous Observability): the two limits have separate
 * codes, so a timeout tuned too short shows up in the metrics.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8840–8849.
 *
 * Preconditions: messages never contain the session id.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $failure->getCode(); // 8840 after the idle timeout
 *
 * References: ADR-012; OWASP Session Management Cheat Sheet (session
 * expiration).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
 */
final class SessionExpiredException extends AuthenticatorException
{
    public const int IDLE = 8840;
    public const int ABSOLUTE = 8841;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function idle(): self
    {
        return new self('The session expired after inactivity', self::IDLE);
    }

    public static function absolute(): self
    {
        return new self('The session reached its absolute lifetime', self::ABSOLUTE);
    }
}
