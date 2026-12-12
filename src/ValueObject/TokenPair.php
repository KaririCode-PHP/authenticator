<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * An access token and the refresh token that renews it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): issued together, rotated
 * together; the pair checks that each token is in its place.
 *
 * Spec v4.3.3: Value Object (`final readonly`).
 *
 * Preconditions: the access token is not a refresh token; the refresh token
 * is one.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $pair = $tokens->issuePair($identity);
 *     $response->json(['access_token' => $pair->accessToken->value, 'refresh_token' => $pair->refreshToken->value]);
 *
 * References: ADR-006 (refresh rotation), ADR-012; RFC 6749 §1.5.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-1.5
 *
 * @api
 */
final readonly class TokenPair
{
    public function __construct(
        public AuthToken $accessToken,
        public AuthToken $refreshToken,
    ) {
        if ($accessToken->type === TokenType::Refresh || $refreshToken->type !== TokenType::Refresh) {
            throw ConfigurationException::invalidValue('TokenPair', 'it needs an access token and a refresh token, in that order');
        }
    }
}
