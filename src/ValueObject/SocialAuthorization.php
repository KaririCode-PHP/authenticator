<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

/**
 * A social login in progress: where to send the browser, and what to keep
 * on the server until the provider sends it back.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): one value per started
 * login.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The state ties the callback
 * to this browser (CSRF) and the PKCE verifier ties the code to this client
 * (RFC 7636); both stay server-side, in the application's own session, and
 * __debugInfo() hides them.
 *
 * Preconditions: kept until the callback, used once.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $pending = $social->begin('google');
 *     $session->set('social', $pending);
 *     return $redirect($pending->url);
 *
 * References: ADR-012; RFC 7636 (PKCE); RFC 9700 §2.1 (CSRF and PKCE).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7636
 *
 * @api
 */
final readonly class SocialAuthorization
{
    public function __construct(
        public string $provider,
        public string $url,
        #[\SensitiveParameter]
        public string $state,
        #[\SensitiveParameter]
        public string $codeVerifier,
    ) {}

    /**
     * @return array{provider: string, url: string, state: string, codeVerifier: string}
     */
    public function __debugInfo(): array
    {
        return ['provider' => $this->provider, 'url' => $this->url, 'state' => '[REDACTED]', 'codeVerifier' => '[REDACTED]'];
    }
}
