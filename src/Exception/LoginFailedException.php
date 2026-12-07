<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * Why a login did not succeed, carried by the LoginResult for the audit log.
 *
 * ARFA 1.3 P5 (Continuous Observability): each cause has its own code, so a
 * burst of unknown accounts and a burst of wrong passwords stay apart in the
 * logs without parsing messages.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8800–8809.
 * The login layer returns it inside a
 * {@see \KaririCode\Authenticator\Result\LoginResult}; it is not thrown.
 *
 * Preconditions: the message is for logs only; a client gets the same answer
 * for every cause, so an unknown account and a wrong password look alike.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $login->authenticate($credentials, $context);
 *     $result->failure?->getCode(); // 8800 for a wrong password
 *
 * References: ADR-010, ADR-012; OWASP Authentication Cheat Sheet
 * (authentication responses).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 */
final class LoginFailedException extends AuthenticatorException
{
    public const int INVALID_CREDENTIALS = 8800;
    public const int PROVIDER_REJECTED = 8801;
    public const int ACCOUNT_NOT_FOUND = 8802;
    public const int CONTEXT_EXPIRED = 8803;
    public const int REFRESH_SUBJECT_MISMATCH = 8804;
    public const int PROVIDER_FAILED = 8805;

    private function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct($message, $code, $previous);
    }

    public static function invalidCredentials(): self
    {
        return new self('Login failed: invalid credentials', self::INVALID_CREDENTIALS);
    }

    public static function providerRejected(string $provider): self
    {
        return new self(sprintf('Login provider "%s" rejected the credentials', $provider), self::PROVIDER_REJECTED);
    }

    public static function accountNotFound(): self
    {
        return new self('Login failed: no account for the principal', self::ACCOUNT_NOT_FOUND);
    }

    public static function contextExpired(): self
    {
        return new self('The login context expired and must be started again', self::CONTEXT_EXPIRED);
    }

    public static function refreshSubjectMismatch(): self
    {
        return new self('The refresh token belongs to another subject', self::REFRESH_SUBJECT_MISMATCH);
    }

    /** A provider that failed instead of answering, such as an account store that is down. */
    public static function providerFailed(string $provider, \Throwable $previous): self
    {
        return new self(sprintf('Login provider "%s" failed', $provider), self::PROVIDER_FAILED, $previous);
    }
}
