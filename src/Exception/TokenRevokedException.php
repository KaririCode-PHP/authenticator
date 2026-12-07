<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A token the login layer issued that was revoked before its expiry.
 *
 * ARFA 1.3 P5 (Continuous Observability): a logout, a revoke-all and a
 * reused refresh token have distinct codes; the last one signals token
 * theft and deserves an alert.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8830–8839.
 *
 * Preconditions: messages never contain token identifiers (CWE-532).
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result->failure?->getCode(); // 8834: a retired refresh token came back
 *
 * References: ADR-006 (refresh families), ADR-008 (revocation at the edge),
 * ADR-012; RFC 9700 §4.14.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 */
final class TokenRevokedException extends AuthenticatorException
{
    public const int BY_USER = 8830;
    public const int BY_ADMINISTRATOR = 8831;
    public const int ON_REVOCATION_LIST = 8832;
    public const int BY_REVOKE_ALL = 8833;
    public const int REFRESH_REUSE = 8834;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function byUser(): self
    {
        return new self('The token was revoked by its owner', self::BY_USER);
    }

    public static function byAdministrator(): self
    {
        return new self('The token was revoked by an administrator', self::BY_ADMINISTRATOR);
    }

    public static function onRevocationList(): self
    {
        return new self('The token is on the revocation list', self::ON_REVOCATION_LIST);
    }

    public static function byRevokeAll(): self
    {
        return new self('The token was revoked by a revoke-all of its subject', self::BY_REVOKE_ALL);
    }

    public static function refreshReuse(): self
    {
        return new self('A retired refresh token came back; its family is revoked', self::REFRESH_REUSE);
    }
}
