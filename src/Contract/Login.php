<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;

/**
 * Logs a subject in: the first factor, the second when one is due, and the
 * audit of both.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): no HTTP or cookie type; the
 * application carries tokens in whatever its transport offers.
 *
 * Spec v4.3.3: contract (the 4.1 login Authenticator, renamed by ADR-010).
 * Every method answers with a LoginResult and never throws for a refused
 * login. A result with LoginStatus::MfaRequired carries the challenge token
 * that completeMfa() takes. afterFirstFactor() brings a login checked
 * elsewhere, such as SocialLogin, through the same second step and audit.
 * Sessions and tokens are issued by the application from the identity of a
 * successful result.
 *
 * Preconditions: the device token, when given, is the cookie value from
 * TrustedDevices::trust(); a step-up asks for login() again and checks
 * LoginResult::satisfies().
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: counters, challenges, audit events.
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
 * $result = $login->login(
 *     new Credentials('ana@example.com', 'correct horse battery staple'),
 *     $context,
 * );
 *
 * assert($result->status === LoginStatus::Succeeded && $result->identity?->subject === 'u-42');
 * ```
 *
 * References: ADR-010; ADR-012; NIST SP 800-63B-4 §2 (assurance levels).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 *
 * @api
 */
interface Login
{
    public function login(Credentials $credentials, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult;

    public function completeMfa(#[\SensitiveParameter] string $challengeToken, MfaMethod $method, #[\SensitiveParameter] string $code, AuthenticationContext $context): LoginResult;

    public function afterFirstFactor(LoginResult $firstFactor, string $provider, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult;
}
