<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A token the login layer issued that is past its expiry.
 *
 * ARFA 1.3 P5 (Continuous Observability): access, opaque and refresh tokens
 * expire with different codes, so a client that refreshes too late is told
 * apart from one that never refreshes.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8820–8829.
 *
 * Preconditions: the message never contains the token.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result->failure?->getCode(); // 8822 when the refresh token expired
 *
 * References: ADR-012; RFC 7519 §4.1.4.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4
 */
final class TokenExpiredException extends AuthenticatorException
{
    public const int ACCESS_TOKEN = 8820;
    public const int OPAQUE_TOKEN = 8821;
    public const int REFRESH_TOKEN = 8822;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function accessToken(): self
    {
        return new self('The access token expired', self::ACCESS_TOKEN);
    }

    public static function opaqueToken(): self
    {
        return new self('The opaque token expired', self::OPAQUE_TOKEN);
    }

    public static function refreshToken(): self
    {
        return new self('The refresh token expired; log in again', self::REFRESH_TOKEN);
    }
}
