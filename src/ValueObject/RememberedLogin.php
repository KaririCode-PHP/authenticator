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
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Session\RememberMe;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $rememberMe = new RememberMe(
 *     new InMemoryOpaqueTokenStorage(),
 *     new RevocationStore(new InMemoryCounterStore()),
 * );
 * $cookie = $rememberMe->issue(new Identity('u-42', AuthenticationScheme::Password))->value;
 *
 * $restored = $rememberMe->restore($cookie);
 *
 * assert($restored?->identity->subject === 'u-42');
 * assert($restored->token->value !== $cookie);   // send this one back to the browser
 * ```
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
