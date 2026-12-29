<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\ExternalAccounts;
use KaririCode\Authenticator\Contract\SocialProvider;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Token\Base64Url;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\ForeignIdentityException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\ValueObject\ExternalIdentity;
use KaririCode\Authenticator\ValueObject\SocialAuthorization;
use KaririCode\Authenticator\ValueObject\UserAccount;
use Psr\Clock\ClockInterface;

/**
 * Social login: the authorization code flow with PKCE against the
 * application's external identity providers.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the accounts, the clock and the
 * providers are injected.
 *
 * Spec v4.3.3: final service. begin() draws a 256-bit state and a PKCE
 * verifier of 256 bits (43 base64url characters) and builds the S256
 * challenge. complete() takes the provider from the server-side pending
 * login, never from the callback. With more than one provider it also needs
 * the provider whose redirect URI received the response, and refuses one
 * that differs (8803) before the code reaches any token endpoint: the mix-up
 * defence of RFC 9700 §4.4.2.2, which a pending login alone does not give;
 * without that provider it answers ProviderUnavailable with
 * InvalidValueException. It then compares the state in constant time,
 * redeems the code, and follows or creates the account link. A provider
 * failure is refused with LoginProviderFailedException and its cause; a
 * provider's identity that names another provider is refused with 8801. A
 * successful login is at AuthenticationLevel::Password with
 * AuthenticationScheme::Federated; pass it to Login::afterFirstFactor() for
 * the second step and the audit.
 *
 * Preconditions: providers with distinct names; with more than one, a
 * redirect URI of its own for each provider; the pending login kept in the
 * application's session between begin() and complete().
 *
 * Thread-safety: immutable; the collaborators carry the concurrency.
 *
 * Side effects: HTTP calls through the providers; account writes through
 * register().
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\ExternalAccounts;
 * use KaririCode\Authenticator\Contract\SocialProvider;
 * use KaririCode\Authenticator\Core\SocialLogin;
 * use KaririCode\Authenticator\ValueObject\ExternalIdentity;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $google = new class () implements SocialProvider {
 *     public function name(): string
 *     {
 *         return 'google';
 *     }
 *
 *     public function authorizationUrl(string $state, string $codeChallenge, array $scopes): string
 *     {
 *         return "https://accounts.google.com/o/oauth2/v2/auth?state={$state}";
 *     }
 *
 *     public function exchange(string $code, string $codeVerifier): ExternalIdentity
 *     {
 *         return new ExternalIdentity('google', '7731');
 *     }
 * };
 * $accounts = new class () implements ExternalAccounts {
 *     public function find(ExternalIdentity $identity): ?UserAccount
 *     {
 *         return new UserAccount('u-42');
 *     }
 *
 *     public function register(ExternalIdentity $identity): ?UserAccount
 *     {
 *         return null;
 *     }
 * };
 * $social = new SocialLogin($accounts, null, $google);
 *
 * $pending = $social->begin('google');   // keep it, redirect the browser to $pending->url
 * $result = $social->complete($pending, 'code-from-callback', $pending->state, 'google');
 *
 * assert($result->identity?->subject === 'u-42');
 * ```
 *
 * References: ADR-012; RFC 7636; RFC 9700 §2.1 and §4.4.2 (mix-up attacks);
 * OWASP OAuth 2.0 Cheat Sheet.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2
 *
 * @api
 */
final readonly class SocialLogin
{
    /** @var array<string, SocialProvider> */
    private array $providers;

    public function __construct(
        private ExternalAccounts $accounts,
        private ?ClockInterface $clock = null,
        SocialProvider ...$providers,
    ) {
        $byName = [];
        foreach ($providers as $provider) {
            if (isset($byName[$provider->name()])) {
                throw InvalidValueException::duplicateProvider(subject: 'SocialLogin', provider: $provider->name());
            }

            $byName[$provider->name()] = $provider;
        }

        $this->providers = $byName;
    }

    /**
     * Starts a login with the provider; an empty scope list asks for the provider's defaults.
     *
     * @param list<string> $scopes
     */
    public function begin(string $provider, array $scopes = []): SocialAuthorization
    {
        $social = $this->providers[$provider] ?? throw ProviderNotRegisteredException::named($provider);
        $state = Base64Url::encode(random_bytes(32));
        $verifier = Base64Url::encode(random_bytes(32));

        return new SocialAuthorization(provider: $provider, url: $social->authorizationUrl(state: $state, codeChallenge: Base64Url::encode(hash('sha256', $verifier, true)), scopes: $scopes), state: $state, codeVerifier: $verifier);
    }

    /**
     * Ends the login on the callback. $callbackProvider names the provider whose redirect URI received
     * the response; it may be left out only when one provider is registered (RFC 9700 §4.4.2).
     */
    public function complete(SocialAuthorization $pending, #[\SensitiveParameter] string $code, string $state, ?string $callbackProvider = null): LoginResult
    {
        $social = $this->providers[$pending->provider] ?? null;
        if ($social === null) {
            return LoginResult::providerUnavailable(ProviderNotRegisteredException::named($pending->provider));
        }

        $refusal = $this->refusal(pending: $pending, state: $state, callbackProvider: $callbackProvider);
        if ($refusal !== null) {
            return $refusal;
        }

        $external = $this->exchange(social: $social, code: $code, verifier: $pending->codeVerifier);
        if ($external instanceof LoginFailedException) {
            return LoginResult::failed($external);
        }

        $account = $this->account($external);

        return $account === null
            ? LoginResult::failed(AccountNotFoundException::forPrincipal())
            : LoginResult::succeeded($account->identity(AuthenticationScheme::Federated, $this->clock?->now() ?? new \DateTimeImmutable()));
    }

    /** Why the response cannot redeem its code, or null: it belongs to another provider or another login. */
    private function refusal(SocialAuthorization $pending, string $state, ?string $callbackProvider): ?LoginResult
    {
        if ($callbackProvider === null && count($this->providers) > 1) {
            return LoginResult::providerUnavailable(InvalidValueException::callbackProviderRequired());
        }

        $sameProvider = $callbackProvider === null || $callbackProvider === $pending->provider;

        return $sameProvider && hash_equals($pending->state, $state) ? null : LoginResult::failed(LoginContextExpiredException::mustRestart());
    }

    private function exchange(SocialProvider $social, string $code, string $verifier): ExternalIdentity|LoginFailedException
    {
        try {
            $external = $social->exchange($code, $verifier);
        } catch (\Throwable $failure) {
            return LoginProviderFailedException::unavailable($social->name(), $failure);
        }

        return $external->provider === $social->name() ? $external : ForeignIdentityException::returnedBy($social->name());
    }

    private function account(ExternalIdentity $external): ?UserAccount
    {
        return $this->accounts->find($external) ?? ($external->verifiedEmail === null ? null : $this->accounts->register($external));
    }
}
