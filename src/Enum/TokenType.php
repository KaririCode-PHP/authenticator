<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * The purposes a token issued by the login layer can serve.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): every token carries its
 * type, so a token minted for one purpose is refused for another.
 *
 * Spec v4.3.3: pure enum.
 *
 * Preconditions: none.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * assert(TokenType::PasswordReset->isSingleUse());
 * assert(TokenType::Jwt->jwtType() === 'at+jwt');   // the typ header of an access token
 * assert(TokenType::Opaque->jwtType() === null && !TokenType::Opaque->requiresJti());
 * ```
 *
 * References: ADR-003 (mandatory jti), ADR-012; RFC 8725 §3.11 (explicit
 * typing).
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725#section-3.11
 *
 * @api
 */
enum TokenType
{
    /** A signed access token, validated by its signature. */
    case Jwt;

    /** A random access token whose state lives on the server. */
    case Opaque;

    /** A token that buys a new access token and is rotated on use. */
    case Refresh;

    /** A single-use token for a password reset. */
    case PasswordReset;

    /** A single-use token that proves control of an e-mail address. */
    case EmailVerification;

    /** A single-use token in a passwordless login link. */
    case LoginLink;

    /** Whether the token is consumed by its first successful use. */
    public function isSingleUse(): bool
    {
        return match ($this) {
            self::PasswordReset, self::EmailVerification, self::LoginLink => true,
            self::Jwt, self::Opaque, self::Refresh => false,
        };
    }

    /** Whether the token needs a jti to be revoked or consumed. */
    public function requiresJti(): bool
    {
        return $this !== self::Opaque;
    }

    /**
     * The JOSE typ header of the token as a JWT, or null for an opaque token:
     * each purpose has its own type, so a validator refuses the others
     * (RFC 8725 §3.11); access tokens use RFC 9068's at+jwt.
     */
    public function jwtType(): ?string
    {
        return match ($this) {
            self::Jwt => 'at+jwt',
            self::Refresh => 'refresh+jwt',
            self::PasswordReset => 'password-reset+jwt',
            self::EmailVerification => 'email-verification+jwt',
            self::LoginLink => 'login-link+jwt',
            self::Opaque => null,
        };
    }
}
