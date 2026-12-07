<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * An attempt refused by a rate limiter before any credential was checked.
 *
 * ARFA 1.3 P5 (Continuous Observability): login and second-factor throttling
 * have separate codes; the wait travels with the exception for Retry-After.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8870–8879.
 *
 * Preconditions: $retryAfterSeconds is at least 1.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $failure->retryAfterSeconds; // seconds for a Retry-After header
 *
 * References: ADR-012; RFC 6585 §4; RFC 9110 §10.2.3.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6585#section-4
 */
final class RateLimitExceededException extends AuthenticatorException
{
    public const int LOGIN = 8870;
    public const int MFA = 8871;

    private function __construct(string $message, int $code, public readonly int $retryAfterSeconds)
    {
        parent::__construct($message, $code);
    }

    public static function login(int $retryAfterSeconds): self
    {
        $seconds = max(1, $retryAfterSeconds);

        return new self(sprintf('Too many login attempts; retry after %d s', $seconds), self::LOGIN, $seconds);
    }

    public static function mfa(int $retryAfterSeconds): self
    {
        $seconds = max(1, $retryAfterSeconds);

        return new self(sprintf('Too many verification attempts; retry after %d s', $seconds), self::MFA, $seconds);
    }
}
