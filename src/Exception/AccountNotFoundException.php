<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login whose principal has no account.
 *
 * ARFA 1.3 P5 (Continuous Observability): the audit log tells it from a wrong
 * password; a client gets the same answer for both.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Unauthenticated; code 8802 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\AccountNotFoundException;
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
 *         return new ExternalIdentity('github', '1001');   // no verified e-mail
 *     }
 * };
 * $accounts = new class implements ExternalAccounts {
 *     public function find(ExternalIdentity $identity): ?UserAccount { return null; }
 *     public function register(ExternalIdentity $identity): ?UserAccount { return null; }
 * };
 * $social = new SocialLogin($accounts, null, $github);
 * $pending = $social->begin('github');
 *
 * $result = $social->complete($pending, 'code-from-callback', $pending->state);
 *
 * assert($result->failure instanceof AccountNotFoundException);
 * assert($result->failure->getCode() === 8802);
 * ```
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class AccountNotFoundException extends LoginFailedException implements Unauthenticated
{
    public const int CODE = 8802;

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    public static function forPrincipal(): self
    {
        return new self('Login failed: no account for the principal');
    }
}
