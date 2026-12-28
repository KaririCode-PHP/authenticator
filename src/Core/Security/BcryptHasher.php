<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\HashedPassword;

/**
 * Hashes passwords with bcrypt, for a PHP build without Argon2 or for hashes
 * an existing system wrote.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the cost is fixed at
 * construction; raising it makes needsRehash() true for older hashes.
 *
 * Spec v4.3.3: final service. The password goes to bcrypt as it is: a
 * pre-hash would make the stored hashes unreadable to password_verify() and
 * to {@see Argon2idHasher}, and an unpeppered one invites password shucking.
 * Bcrypt reads at most 72 bytes; Argon2idHasher has no such limit.
 *
 * Preconditions: cost 10–16.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 *
 * $hasher = new BcryptHasher(cost: 10);
 * $stored = new HashedPassword(password_hash('s3cret-passphrase', PASSWORD_BCRYPT));
 *
 * assert($hasher->verify('s3cret-passphrase', $stored));
 * assert((new BcryptHasher(cost: 13))->needsRehash($hasher->hash('s3cret-passphrase')));
 * ```
 *
 * References: ADR-012; OWASP Password Storage Cheat Sheet (bcrypt,
 * pre-hashing).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#bcrypt
 *
 * @api
 */
final readonly class BcryptHasher implements PasswordHasher
{
    public function __construct(private int $cost = 12)
    {
        if ($cost < 10 || $cost > 16) {
            throw InvalidPolicyException::outsideRange(policy: 'BcryptHasher', setting: 'cost', minimum: 10, maximum: 16);
        }
    }

    #[\Override]
    public function hash(#[\SensitiveParameter] string $plaintext): HashedPassword
    {
        return new HashedPassword(password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => $this->cost]));
    }

    #[\Override]
    public function verify(#[\SensitiveParameter] string $plaintext, HashedPassword $hashed): bool
    {
        return password_verify($plaintext, $hashed->hash);
    }

    #[\Override]
    public function needsRehash(HashedPassword $hashed): bool
    {
        return password_needs_rehash($hashed->hash, PASSWORD_BCRYPT, ['cost' => $this->cost]);
    }
}
