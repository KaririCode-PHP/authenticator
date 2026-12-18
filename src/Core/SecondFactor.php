<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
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
 * at AuthenticationLevel::Mfa, once per challenge. The 4.1 orchestrator
 * never issued a challenge after a password login.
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
 *     $result = $secondFactor->begin($identity, $deviceCookie); // Succeeded or MfaRequired
 *     $result = $secondFactor->complete($result->challengeToken, MfaMethod::Totp, '123456');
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

        return $provider->verify($subject, $code) ? $this->finish($challengeToken, $subject) : $this->wrongCode($subject);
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
