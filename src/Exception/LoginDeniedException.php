<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused for wrong credentials or an unknown account.
 *
 * ARFA 1.3 P5 (Continuous Observability): an unknown account and a wrong
 * password share 8800 on purpose, so not even a careless caller can tell them
 * apart (CWE-204).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The login layer returns it inside a LoginResult; it is not thrown.
 * Family Unauthenticated; code 8800 (`CODE`).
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
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 * use KaririCode\Authenticator\Exception\LoginDeniedException;
 * use KaririCode\Authenticator\Provider\PasswordProvider;
 * use KaririCode\Authenticator\ValueObject\Credentials;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $users = new class implements UserProvider {
 *     public function findByPrincipal(string $principal): ?UserAccount { return null; }
 *     public function findBySubject(string $subject): ?UserAccount { return null; }
 *     public function updatePasswordHash(string $subject, HashedPassword $hash): void {}
 * };
 * $provider = new PasswordProvider($users, new BcryptHasher());
 *
 * $result = $provider->login(new Credentials('nobody@example.com', 'a long passphrase'));
 *
 * assert($result->failure instanceof LoginDeniedException);
 * assert($result->failure->getCode() === 8800);   // the same answer as for a wrong password
 * ```
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet (authentication responses).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages
 *
 * @api
 */
final class LoginDeniedException extends LoginFailedException implements Unauthenticated
{
    public const int CODE = 8800;

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    public static function invalidCredentials(): self
    {
        return new self('Login failed: invalid credentials');
    }
}
