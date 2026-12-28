<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * Why a login did not succeed, carried by the LoginResult for the audit log:
 * a category with one final class per cause.
 *
 * ARFA 1.3 P5 (Continuous Observability): each cause has its own class and
 * code, so the audit log needs no message parsing. An unknown account and a
 * wrong password share 8800 on purpose: not even a careless caller can tell
 * them apart (CWE-204).
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8800–8809. The login layer returns it inside a LoginResult;
 * it does not throw it. Each class implements the family of its cause:
 * Unauthenticated, Configuration for a provider that answers with a
 * foreign identity, Runtime for one that fails (ADR-014).
 *
 * Preconditions: the message is for logs only; a client gets the same answer
 * for every cause, so an unknown account and a wrong password look alike.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 * use KaririCode\Authenticator\Exception\LoginFailedException;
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
 *
 * $result = (new PasswordProvider($users, new BcryptHasher()))
 *     ->login(new Credentials('nobody@example.com', 'a long passphrase'));
 *
 * assert($result->failure instanceof LoginFailedException);   // the cause, for the audit log
 * assert($result->failure->getCode() === 8800);
 * ```
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet (authentication responses).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
abstract class LoginFailedException extends AuthenticatorException
{
    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
