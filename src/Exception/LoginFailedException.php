<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * Why a login did not succeed, carried by the LoginResult for the audit log.
 *
 * ARFA 1.3 P5 (Continuous Observability): each cause has its own code, so
 * the audit log needs no message parsing. An unknown account and a wrong
 * password share 8800 on purpose: not even a careless caller can tell them
 * apart (CWE-204).
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8800–8809.
 * The login layer returns it inside a
 * {@see \KaririCode\Authenticator\Core\Result\LoginResult}; it is not thrown.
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
 *     $result = $login->login($credentials, $context);
 *     $result->failure?->getCode(); // 8800 for a wrong password or an unknown account
 *
 * Family Unauthenticated (ADR-013).
 *
 * References: ADR-010, ADR-012, ADR-013; OWASP Authentication Cheat Sheet
 * (authentication responses).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class LoginFailedException extends AuthenticatorException implements Unauthenticated
{
    public const int INVALID_CREDENTIALS = 8800;
    public const int PROVIDER_REJECTED = 8801;
    public const int ACCOUNT_NOT_FOUND = 8802;
    public const int CONTEXT_EXPIRED = 8803;
    public const int PROVIDER_FAILED = 8805;

    /** The login provider that rejected the credentials or failed (8801, 8805); a name from the request, so never in the message. */
    public private(set) ?string $provider = null;

    private function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }

    public static function invalidCredentials(): self
    {
        return new self('Login failed: invalid credentials', self::INVALID_CREDENTIALS);
    }

    public static function providerRejected(string $provider): self
    {
        $rejected = new self('The login provider rejected the credentials', self::PROVIDER_REJECTED);
        $rejected->provider = $provider;

        return $rejected;
    }

    public static function accountNotFound(): self
    {
        return new self('Login failed: no account for the principal', self::ACCOUNT_NOT_FOUND);
    }

    public static function contextExpired(): self
    {
        return new self('The login context expired and must be started again', self::CONTEXT_EXPIRED);
    }

    /** A provider that failed instead of answering, such as an account store that is down. */
    public static function providerFailed(string $provider, \Throwable $previous): self
    {
        $failed = new self(message: 'The login provider failed', code: self::PROVIDER_FAILED, previous: $previous);
        $failed->provider = $provider;

        return $failed;
    }
}
