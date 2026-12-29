<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A second-factor check that did not pass: a category with one final class
 * per cause.
 *
 * ARFA 1.3 P5 (Continuous Observability): a wrong code and a missing
 * enrolment have separate classes and codes; the second is a system state,
 * not the fault of the user. Too many wrong codes lock the second factor
 * (AccountTemporarilyLockedException).
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8860–8869; each implements Unauthenticated (ADR-013).
 *
 * Preconditions: messages never contain the submitted code.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\MfaProvider;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Core\SecondFactor;
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 * use KaririCode\Authenticator\Exception\MfaFailedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $second = new SecondFactor(
 *     new MfaProviders(new class implements MfaProvider {
 *         public function method(): MfaMethod { return MfaMethod::Totp; }
 *         public function isEnrolled(string $subject): bool { return true; }
 *         public function challenge(string $subject): void {}
 *         public function verify(string $subject, string $code): bool { return false; }
 *     }),
 *     new MfaChallenges(new InMemoryOpaqueTokenStorage()),
 *     new AccountLockout(new InMemoryCounterStore()),
 * );
 * $token = $second->begin(new Identity('u-42', AuthenticationScheme::Password))->challengeToken;
 *
 * $failure = $second->complete($token, MfaMethod::Totp, '000000')->failure;
 *
 * assert($failure instanceof MfaFailedException);   // every second-factor cause
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; RFC 6238; OWASP Multifactor
 * Authentication Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
abstract class MfaFailedException extends AuthenticatorException
{
    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
