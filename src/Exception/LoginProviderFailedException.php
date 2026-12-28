<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Runtime;

/**
 * A login provider that failed instead of answering, such as an account store
 * that is down.
 *
 * ARFA 1.3 P5 (Continuous Observability): a fault of the server, not of the
 * caller (ADR-014).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The provider is `$provider`; its failure is the previous exception.
 * Family Runtime; code 8805 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\ExternalAccounts;
 * use KaririCode\Authenticator\Contract\SocialProvider;
 * use KaririCode\Authenticator\Core\SocialLogin;
 * use KaririCode\Authenticator\Exception\LoginProviderFailedException;
 * use KaririCode\Authenticator\ValueObject\ExternalIdentity;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $github = new class implements SocialProvider {
 *     public function name(): string { return 'github'; }
 *     public function authorizationUrl(string $state, string $codeChallenge, array $scopes): string
 *     {
 *         return "https://github.example/authorize?state={$state}";
 *     }
 *     public function exchange(string $code, string $codeVerifier): ExternalIdentity
 *     {
 *         throw new RuntimeException('token endpoint timeout');
 *     }
 * };
 * $accounts = new class implements ExternalAccounts {
 *     public function find(ExternalIdentity $identity): ?UserAccount { return null; }
 *     public function register(ExternalIdentity $identity): ?UserAccount { return null; }
 * };
 * $social = new SocialLogin($accounts, null, $github);
 * $pending = $social->begin('github');
 *
 * $failure = $social->complete($pending, 'code-from-callback', $pending->state)->failure;
 *
 * assert($failure instanceof LoginProviderFailedException && $failure->provider === 'github');
 * assert($failure->getPrevious()?->getMessage() === 'token endpoint timeout');
 * ```
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class LoginProviderFailedException extends LoginFailedException implements Runtime
{
    public const int CODE = 8805;

    /** The login provider that rejected the credentials or failed (8801, 8805); a name from the request, so never in the message. */
    public private(set) string $provider = '';

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    /** A provider that failed instead of answering, such as an account store that is down. */
    public static function unavailable(string $provider, \Throwable $previous): self
    {
        $failed = new self(message: 'The login provider failed', previous: $previous);
        $failed->provider = $provider;

        return $failed;
    }
}
