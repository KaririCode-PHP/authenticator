<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
use KaririCode\Authenticator\Contract\ReservingLockoutPolicy;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
use KaririCode\Authenticator\Core\Mfa\MfaProviders;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Session\TrustedDevices;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\InvalidMfaCodeException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\MfaNotEnrolledException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;

/**
 * The second step of a login: asks for a second factor when the subject has
 * one, and checks the answer.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the methods, the challenges, the
 * failure policy and the trusted devices are injected.
 *
 * Spec v4.3.3: final service. begin() lets a subject without a second factor
 * through, and one on a device it trusts, both at AuthenticationLevel::
 * Password; anyone else gets a challenge. complete() checks the code with
 * the chosen method, counts wrong codes against the subject in the failure
 * policy (a lock then refuses new challenges too), and finishes the login
 * at AuthenticationLevel::Mfa, once per challenge. With a
 * {@see ReservingLockoutPolicy}, as AccountLockout is, codes answered at once
 * count before the first of them has failed. The 4.1 orchestrator never
 * issued a challenge after a password login.
 *
 * Preconditions: a failure policy whose limit respects NIST SP 800-63B-4
 * §3.2.2 (at most 100 consecutive failures); the account key is `mfa:` and
 * the subject, apart from the principals of the password lockout.
 *
 * Thread-safety: immutable; the collaborators carry the concurrency.
 *
 * Side effects: challenge storage, failure counters, providers' challenges.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Core\Mfa\Totp;
 * use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Core\SecondFactor;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Enum\AuthenticationLevel;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use Psr\Clock\ClockInterface;
 *
 * $secrets = new class () implements TotpSecretStore {
 *     private array $secrets = [];
 *
 *     public function find(string $subject): ?string
 *     {
 *         return $this->secrets[$subject] ?? null;
 *     }
 *
 *     public function save(string $subject, string $secret): void
 *     {
 *         $this->secrets[$subject] = $secret;
 *     }
 *
 *     public function delete(string $subject): void
 *     {
 *         unset($this->secrets[$subject]);
 *     }
 * };
 * $clock = new class () implements ClockInterface {
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('2026-12-01 12:00:00 UTC');
 *     }
 * };
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $key = random_bytes(20);
 * $secrets->save('u-42', Base32::encode($key));
 * $counters = new InMemoryCounterStore();
 * $secondFactor = new SecondFactor(
 *     new MfaProviders(new TotpMfaProvider($secrets, new TotpVerifier($counters, $clock))),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout($counters),
 * );
 *
 * $pending = $secondFactor->begin($ana);   // LoginStatus::MfaRequired
 * $code = Totp::at($key, $clock->now()->getTimestamp());
 * $result = $secondFactor->complete((string) $pending->challengeToken, MfaMethod::Totp, $code);
 *
 * assert($result->satisfies(AuthenticationLevel::Mfa));
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §2.2 (AAL2) and §3.2.2 (rate
 * limiting); CWE-307.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 *
 * @api
 */
final readonly class SecondFactor
{
    public function __construct(
        private MfaProviders $providers,
        private MfaChallenges $challenges,
        private AccountLockoutPolicy $failures,
        private ?TrustedDevices $devices = null,
    ) {}

    /** After a first factor: success when no second factor is due, else a challenge or the lock in force. */
    public function begin(Identity $identity, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult
    {
        if ($this->providers->enrolled($identity->subject) === [] || $this->trusted($identity->subject, $deviceToken)) {
            return LoginResult::succeeded($identity);
        }

        $lockedUntil = $this->failures->lockedUntil(self::account($identity->subject));

        return $lockedUntil === null
            ? LoginResult::mfaRequired($this->challenges->issue($identity)->value)
            : LoginResult::accountLocked(AccountTemporarilyLockedException::until($lockedUntil));
    }

    /**
     * The methods the waiting subject can answer with; empty for an unknown challenge.
     *
     * @return list<MfaMethod>
     */
    public function methods(#[\SensitiveParameter] string $challengeToken): array
    {
        $subject = $this->subject($challengeToken);

        return $subject === null ? [] : $this->providers->enrolled($subject);
    }

    /** Asks the method to deliver a code (a text message, an e-mail); false for an unknown challenge or method. */
    public function challenge(#[\SensitiveParameter] string $challengeToken, MfaMethod $method): bool
    {
        $subject = $this->subject($challengeToken);
        $provider = $this->providers->find($method);
        if ($subject === null || $provider === null || !$provider->isEnrolled($subject)) {
            return false;
        }

        $provider->challenge($subject);

        return true;
    }

    /** The subject waiting on the challenge, or null. */
    public function subject(#[\SensitiveParameter] string $challengeToken): ?string
    {
        return $this->challenges->pending($challengeToken)?->subject;
    }

    public function complete(#[\SensitiveParameter] string $challengeToken, MfaMethod $method, #[\SensitiveParameter] string $code): LoginResult
    {
        $subject = $this->subject($challengeToken);
        if ($subject === null) {
            return LoginResult::failed(LoginContextExpiredException::mustRestart());
        }

        $lockedUntil = $this->failures->lockedUntil(self::account($subject));
        if ($lockedUntil !== null) {
            return LoginResult::accountLocked(AccountTemporarilyLockedException::until($lockedUntil));
        }

        $provider = $this->providers->find($method);
        if ($provider === null || !$provider->isEnrolled($subject)) {
            return LoginResult::failed(MfaNotEnrolledException::forAccount());
        }

        $check = fn(): LoginResult => $provider->verify($subject, $code) ? $this->finish($challengeToken, $subject) : $this->wrongCode($subject);

        return $this->failures instanceof ReservingLockoutPolicy
            ? $this->failures->attempt(self::account($subject), $check) ?? LoginResult::rateLimited(RateLimitExceededException::atOnce())
            : $check();
    }

    private function finish(string $challengeToken, string $subject): LoginResult
    {
        $identity = $this->challenges->redeem($challengeToken);
        if ($identity === null) {
            return LoginResult::failed(LoginContextExpiredException::mustRestart());
        }

        $this->failures->reset(self::account($subject));

        return LoginResult::succeeded($identity, AuthenticationLevel::Mfa);
    }

    private function wrongCode(string $subject): LoginResult
    {
        $lockedUntil = $this->failures->recordFailure(self::account($subject));

        return $lockedUntil === null
            ? LoginResult::failed(InvalidMfaCodeException::rejected())
            : LoginResult::accountLocked(AccountTemporarilyLockedException::until($lockedUntil));
    }

    private function trusted(string $subject, ?string $deviceToken): bool
    {
        return $deviceToken !== null && $this->devices?->isTrusted($deviceToken, $subject) === true;
    }

    private static function account(string $subject): string
    {
        return 'mfa:' . $subject;
    }
}
