<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\ValueObject\HashedPassword;

/**
 * Turns a password into a stored hash and checks a password against one.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a hasher holds only its cost
 * parameters; every hash it returns is a new value.
 *
 * Spec v4.3.3: contract. verify() accepts any password_hash() value, so the
 * stored hashes of another hasher, or of another system, keep working;
 * needsRehash() reports the ones a login should replace. Implement
 * {@see DecoyHasher} as well, and a login costs one hash in every process.
 *
 * Preconditions: verify() compares in constant time; the plaintext never
 * appears in a hash, a message or a dump.
 *
 * Thread-safety: implementations hold no mutable state.
 *
 * Side effects: none; hashing costs CPU and memory by design.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 *
 * $legacy = (new BcryptHasher(cost: 10))->hash('correct horse battery staple');
 * $hasher = new Argon2idHasher();
 *
 * assert($hasher->verify('correct horse battery staple', $legacy));
 * assert($hasher->needsRehash($legacy));   // store $hasher->hash($password) after this login
 * ```
 *
 * References: ADR-012; OWASP Password Storage Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
 *
 * @api
 */
interface PasswordHasher
{
    public function hash(#[\SensitiveParameter] string $plaintext): HashedPassword;

    public function verify(#[\SensitiveParameter] string $plaintext, HashedPassword $hashed): bool;

    /** Whether the hash was made with another algorithm or other parameters than this hasher's. */
    public function needsRehash(HashedPassword $hashed): bool;
}
