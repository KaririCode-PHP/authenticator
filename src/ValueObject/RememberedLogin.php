<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Core\Identity\Identity;

/**
 * A login restored from a remember-me token: the identity and the token
 * that replaces the one presented.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): both parts come from one
 * exchange.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The login it restores is at
 * AuthenticationLevel::Remembered: sensitive actions ask for the password
 * again.
 *
 * Preconditions: the new token replaces the presented one in the client.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $restored = $rememberMe->restore($cookieValue);
 *     $cookies->set('remember', $restored?->token->value);
 *
 * References: ADR-012; OWASP Session Management Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
 *
 * @api
 */
final readonly class RememberedLogin
{
    public function __construct(
        public Identity $identity,
        public AuthToken $token,
    ) {}
}
