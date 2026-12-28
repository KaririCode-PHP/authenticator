<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Result;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;

/**
 * What a login attempt produced: an identity, a pending second factor or a
 * typed failure.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): built through its named
 * constructors only, so a success always has an identity and a failure
 * always has a reason.
 *
 * Spec v4.3.3: Value Object (`final readonly`); the login layer's result,
 * beside the per-request {@see AuthenticationResult} (ADR-010 rule 2
 * renamed it from the login layer's AuthenticationResult). Expected
 * outcomes are results, not exceptions (Spec v4.3.3 §8).
 *
 * Preconditions: identity is set exactly when the status is Succeeded;
 * failure is set for Failed, AccountLocked, RateLimited and
 * ProviderUnavailable; the challenge token only for MfaRequired.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Enum\AuthenticationLevel;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $result = LoginResult::succeeded($ana);
 *
 * assert($result->satisfies(AuthenticationLevel::Password));
 * assert(!$result->satisfies(AuthenticationLevel::Mfa));   // ask for a second factor first
 * ```
 *
 * References: ADR-010 rule 2, ADR-012; Spec v4.3.3 §8.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class LoginResult
{
    private function __construct(
        public LoginStatus $status,
        public ?Identity $identity,
        public ?AuthenticatorException $failure,
        public AuthenticationLevel $level,
        #[\SensitiveParameter]
        public ?string $challengeToken,
    ) {}

    public static function succeeded(Identity $identity, AuthenticationLevel $level = AuthenticationLevel::Password): self
    {
        return new self(status: LoginStatus::Succeeded, identity: $identity, failure: null, level: $level, challengeToken: null);
    }

    public static function mfaRequired(#[\SensitiveParameter] string $challengeToken): self
    {
        return new self(status: LoginStatus::MfaRequired, identity: null, failure: null, level: AuthenticationLevel::Anonymous, challengeToken: $challengeToken);
    }

    public static function failed(AuthenticatorException $failure): self
    {
        return new self(status: LoginStatus::Failed, identity: null, failure: $failure, level: AuthenticationLevel::Anonymous, challengeToken: null);
    }

    public static function accountLocked(AccountLockedException $failure): self
    {
        return new self(status: LoginStatus::AccountLocked, identity: null, failure: $failure, level: AuthenticationLevel::Anonymous, challengeToken: null);
    }

    public static function rateLimited(RateLimitExceededException $failure): self
    {
        return new self(status: LoginStatus::RateLimited, identity: null, failure: $failure, level: AuthenticationLevel::Anonymous, challengeToken: null);
    }

    public static function providerUnavailable(AuthenticatorException $failure): self
    {
        return new self(status: LoginStatus::ProviderUnavailable, identity: null, failure: $failure, level: AuthenticationLevel::Anonymous, challengeToken: null);
    }

    public function isSuccess(): bool
    {
        return $this->status->isSuccess();
    }

    /** Whether the login succeeded at $required or a stronger level. */
    public function satisfies(AuthenticationLevel $required): bool
    {
        return $this->isSuccess() && $this->level->satisfies($required);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'status' => $this->status->name,
            'identity' => $this->identity,
            'failure' => $this->failure,
            'level' => $this->level->name,
            'challengeToken' => $this->challengeToken === null ? null : '[REDACTED]',
        ];
    }
}
