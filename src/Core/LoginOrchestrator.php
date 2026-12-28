<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\Login;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Event\EventSink;
use KaririCode\Authenticator\Event\LoginFailed;
use KaririCode\Authenticator\Event\LoginSucceeded;
use KaririCode\Authenticator\Event\SecondFactorRequested;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;

/**
 * Signs a user in, from the credentials to an identity: throttling, the
 * provider for the credentials, the second factor and the audit events.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the providers, the guard, the second
 * step and the event sink are injected; without a second step every login
 * ends at the first factor, and without a sink nothing is emitted.
 *
 * Spec v4.3.3: final service implementing {@see Login}. The principal is
 * trimmed and lower-cased before any limiter key, lockout or lookup, so
 * `Ana@Example.com ` and `ana@example.com` share one account and one
 * budget. Only LoginStatus::Failed charges the guard: a refusal or an
 * unavailable provider is not the guesser's attempt. A provider that throws
 * yields LoginStatus::ProviderUnavailable with the cause attached, and an
 * unknown provider key yields the same with ProviderNotRegisteredException.
 * Every answer emits one event: LoginSucceeded, SecondFactorRequested or
 * LoginFailed.
 *
 * Preconditions: providers compare principals in lower case.
 *
 * Thread-safety: immutable; the collaborators carry the concurrency.
 *
 * Side effects: limiter and lockout writes, challenges, events.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\LoginGuard;
 * use KaririCode\Authenticator\Core\LoginOrchestrator;
 * use KaririCode\Authenticator\Core\ProviderRegistry;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Provider\PasswordProvider;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 * use KaririCode\Authenticator\ValueObject\Credentials;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 * use KaririCode\Contract\Resilience\RateLimitDecision;
 * use KaririCode\Contract\Resilience\RateLimiter;
 *
 * $hasher = new Argon2idHasher();
 * $users = new class ($hasher->hash('correct horse battery staple')) implements UserProvider {
 *     public function __construct(private HashedPassword $hash) {}
 *
 *     public function findByPrincipal(string $principal): ?UserAccount
 *     {
 *         return $principal === 'ana@example.com' ? $this->findBySubject('u-42') : null;
 *     }
 *
 *     public function findBySubject(string $subject): ?UserAccount
 *     {
 *         return new UserAccount($subject, $this->hash);
 *     }
 *
 *     public function updatePasswordHash(string $subject, HashedPassword $hash): void {}
 * };
 * $unlimited = new class () implements RateLimiter {
 *     public function attempt(string $key, int $cost = 1): RateLimitDecision
 *     {
 *         return $this->peek($key);
 *     }
 *
 *     public function peek(string $key): RateLimitDecision
 *     {
 *         return new class () implements RateLimitDecision {
 *             public bool $allowed = true;
 *             public int $limit = 10;
 *             public int $remaining = 9;
 *             public int $retryAfter = 0;
 *             public int $resetAfter = 0;
 *         };
 *     }
 *
 *     public function reset(string $key): void {}
 * };
 * $login = new LoginOrchestrator(
 *     new ProviderRegistry(new PasswordProvider($users, $hasher)),
 *     new LoginGuard($unlimited, $unlimited, new AccountLockout(new InMemoryCounterStore())),
 * );
 *
 * $context = new AuthenticationContext(ipAddress: '203.0.113.7');
 * $result = $login->login(new Credentials(' ANA@example.com', 'not her password'), $context);
 *
 * assert($result->status === LoginStatus::Failed && $result->identity === null);
 * ```
 *
 * References: ADR-012; OWASP Authentication Cheat Sheet; NIST SP 800-63B-4
 * §3.2.2 (rate limiting).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class LoginOrchestrator implements Login
{
    public function __construct(
        private ProviderRegistry $providers,
        private LoginGuard $guard,
        private ?SecondFactor $secondFactor = null,
        private ?EventSink $events = null,
    ) {}

    #[\Override]
    public function login(Credentials $credentials, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult
    {
        $principal = mb_strtolower(trim($credentials->principal));
        $refusal = $principal === ''
            ? LoginResult::failed(LoginDeniedException::invalidCredentials())
            : $this->guard->refusal($principal, $context->ipAddress);
        if ($refusal !== null) {
            return $this->report(result: $refusal, account: $principal, provider: $credentials->provider, context: $context);
        }

        $result = $this->verify(new Credentials(principal: $principal, secret: $credentials->secret, provider: $credentials->provider, metadata: $credentials->metadata));
        if ($result->identity === null) {
            $answer = $result->status === LoginStatus::Failed ? $this->guard->failed(principal: $principal, ipAddress: $context->ipAddress, failure: $result) : $result;

            return $this->report(result: $answer, account: $principal, provider: $credentials->provider, context: $context);
        }

        $this->guard->succeeded($principal);

        return $this->afterFirstFactor(firstFactor: $result, provider: $credentials->provider, context: $context, deviceToken: $deviceToken);
    }

    #[\Override]
    public function completeMfa(#[\SensitiveParameter] string $challengeToken, MfaMethod $method, #[\SensitiveParameter] string $code, AuthenticationContext $context): LoginResult
    {
        $provider = 'mfa:' . strtolower($method->name);
        if ($this->secondFactor === null) {
            return $this->report(result: LoginResult::providerUnavailable(ProviderNotRegisteredException::named($provider)), account: '', provider: $provider, context: $context);
        }

        $subject = $this->secondFactor->subject($challengeToken) ?? '';

        return $this->report(result: $this->secondFactor->complete(challengeToken: $challengeToken, method: $method, code: $code), account: $subject, provider: $provider, context: $context);
    }

    #[\Override]
    public function afterFirstFactor(LoginResult $firstFactor, string $provider, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult
    {
        $identity = $firstFactor->identity;
        if ($identity === null) {
            return $this->report(result: $firstFactor, account: '', provider: $provider, context: $context);
        }

        return $this->report(result: $this->secondFactor?->begin($identity, $deviceToken) ?? $firstFactor, account: $identity->subject, provider: $provider, context: $context);
    }

    private function verify(Credentials $credentials): LoginResult
    {
        $provider = $this->providers->find($credentials->provider);
        if ($provider === null) {
            return LoginResult::providerUnavailable(ProviderNotRegisteredException::named($credentials->provider));
        }

        try {
            return $provider->login($credentials);
        } catch (\Throwable $failure) {
            return LoginResult::providerUnavailable(LoginProviderFailedException::unavailable($credentials->provider, $failure));
        }
    }

    private function report(LoginResult $result, string $account, string $provider, AuthenticationContext $context): LoginResult
    {
        $identity = $result->identity;
        $this->events?->emit(match (true) {
            $identity !== null => new LoginSucceeded(identity: $identity, level: $result->level, provider: $provider, context: $context),
            $result->status === LoginStatus::MfaRequired => new SecondFactorRequested(subject: $account, provider: $provider, context: $context),
            default => new LoginFailed(account: $account, provider: $provider, result: $result, context: $context),
        });

        return $result;
    }
}
