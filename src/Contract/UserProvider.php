<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\UserAccount;

/**
 * The application's account store, as the login layer reads it.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; a database, a directory or a
 * remote service implements it, and the login layer never learns which.
 *
 * Spec v4.3.3: contract. ADR-010 rule 4 named it UserProvider so that
 * {@see IdentityProvider} keeps its meaning (validated claims to identity).
 *
 * Preconditions: lookups are exact and do not reveal through timing or
 * errors whether a principal exists; updatePasswordHash() replaces the hash
 * of an existing account.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: updatePasswordHash() writes to the store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Provider\PasswordProvider;
 * use KaririCode\Authenticator\ValueObject\Credentials;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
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
 *
 * $account = $users->findByPrincipal('ana@example.com');
 *
 * assert($account?->subject === 'u-42');
 * assert((new PasswordProvider($users, $hasher))
 *     ->login(new Credentials('ana@example.com', 'correct horse battery staple'))
 *     ->isSuccess());
 * ```
 *
 * References: ADR-010 rule 4, ADR-012.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
interface UserProvider
{
    /** The account a principal (a username or an e-mail address) names, or null. */
    public function findByPrincipal(string $principal): ?UserAccount;

    /** The account with this subject, or null. */
    public function findBySubject(string $subject): ?UserAccount;

    /** Stores a new hash for the account: after a rehash at login or a password change. */
    public function updatePasswordHash(string $subject, HashedPassword $hash): void;
}
