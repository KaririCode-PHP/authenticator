<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\ValueObject\ExternalIdentity;

/**
 * One external identity provider for social login, over the OAuth 2.0
 * authorization code flow with PKCE (OpenID Connect where offered).
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; an adapter wraps the
 * provider's endpoints or a client library such as league/oauth2-client.
 *
 * Spec v4.3.3: contract. The adapter only speaks to the provider: the state
 * and the PKCE pair come from {@see \KaririCode\Authenticator\Core\SocialLogin},
 * so every adapter gets them right. exchange() redeems the code with the
 * verifier, validates what the provider returns (an ID token's signature,
 * issuer and audience) and reads who signed in.
 *
 * Preconditions: a redirect URI registered with the provider and owned by
 * the application; exchange() throws when the provider refuses the code or
 * cannot be reached.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: HTTP calls to the provider.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\SocialProvider;
 * use KaririCode\Authenticator\ValueObject\ExternalIdentity;
 *
 * $google = new class () implements SocialProvider {
 *     public function name(): string
 *     {
 *         return 'google';
 *     }
 *
 *     public function authorizationUrl(string $state, string $codeChallenge, array $scopes): string
 *     {
 *         return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query([
 *             'state' => $state, 'code_challenge' => $codeChallenge,
 *             'code_challenge_method' => 'S256', 'scope' => implode(' ', $scopes),
 *         ]);
 *     }
 *
 *     public function exchange(string $code, string $codeVerifier): ExternalIdentity
 *     {
 *         return new ExternalIdentity('google', '7731');   // after calling the token endpoint
 *     }
 * };
 * $url = $google->authorizationUrl('st-1', 'challenge-1', ['openid', 'email']);
 *
 * assert(str_contains($url, 'code_challenge=challenge-1'));
 * ```
 *
 * References: ADR-012; RFC 6749 §4.1; RFC 7636 §4.3; RFC 9700 §2.1.1;
 * OpenID Connect Core 1.0 §3.1.3.7 (ID token validation).
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
 *
 * @api
 */
interface SocialProvider
{
    /** The name a social login is started with, such as 'google'. */
    public function name(): string;

    /**
     * The provider's authorization endpoint with the client id, the redirect URI, the scopes,
     * the state and the S256 code challenge; an empty scope list asks for the adapter's defaults.
     *
     * @param list<string> $scopes
     */
    public function authorizationUrl(string $state, string $codeChallenge, array $scopes): string;

    public function exchange(#[\SensitiveParameter] string $code, #[\SensitiveParameter] string $codeVerifier): ExternalIdentity;
}
