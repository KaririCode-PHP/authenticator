<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\ResourceExhausted;

/**
 * An attempt refused by a rate limiter before any credential was checked.
 *
 * ARFA 1.3 P5 (Continuous Observability): login throttling has its own
 * code, and the wait travels with the exception for Retry-After; wrong
 * second-factor codes lock instead (AccountTemporarilyLockedException), and
 * end here only when too many of them come at once.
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
 * ```php
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 * use KaririCode\Authenticator\Exception\RateLimitExceededException;
 *
 * // the login guard builds it from the limiter's decision and returns it in the result
 * $result = LoginResult::rateLimited(RateLimitExceededException::login(30));
 *
 * assert($result->status === LoginStatus::RateLimited);
 * assert($result->failure->getCode() === 8870);
 * assert($result->failure->retryAfterSeconds === 30);   // for a Retry-After header
 * ```
 *
 * Family ResourceExhausted (kariricode/contract 2.14): an edge answers 429
 * with Retry-After, and a retry waits retryAfterSeconds (ADR-013).
 *
 * References: ADR-012, ADR-013; RFC 6585 §4; RFC 9110 §10.2.3.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6585#section-4
 *
 * @api
 */
final class RateLimitExceededException extends AuthenticatorException implements ResourceExhausted
{
    public const int CODE = 8870;

    private function __construct(string $message, public readonly int $retryAfterSeconds)
    {
        parent::__construct($message, self::CODE);
    }

    public static function login(int $retryAfterSeconds): self
    {
        $seconds = max(1, $retryAfterSeconds);

        return new self(message: sprintf('Too many login attempts; retry after %d s', $seconds), retryAfterSeconds: $seconds);
    }

    /** As many attempts for the account are being checked as it has failures left; the next can follow one that ended. */
    public static function atOnce(): self
    {
        return new self(message: 'Too many login attempts at once; retry after 1 s', retryAfterSeconds: 1);
    }
}
