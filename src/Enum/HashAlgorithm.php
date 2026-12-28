<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * The password hashing algorithms the login layer verifies.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the algorithm is read from
 * the stored hash itself, so a hash carries its own description.
 *
 * Spec v4.3.3: pure enum; Argon2id is the default, bcrypt is kept for
 * existing hashes.
 *
 * Preconditions: none.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\HashAlgorithm;
 *
 * $stored = password_hash('s3cret', PASSWORD_BCRYPT);
 *
 * assert(HashAlgorithm::of($stored) === HashAlgorithm::Bcrypt);
 * assert(HashAlgorithm::of('5f4dcc3b5aa765d61d8327deb882cf99') === null);   // bare MD5
 * ```
 *
 * References: ADR-012; OWASP Password Storage Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
 *
 * @api
 */
enum HashAlgorithm
{
    case Argon2id;
    case Bcrypt;

    /** The algorithm of a password_hash() value, or null when it is neither. */
    public static function of(#[\SensitiveParameter] string $hash): ?self
    {
        return match (password_get_info($hash)['algo']) {
            PASSWORD_ARGON2ID => self::Argon2id,
            PASSWORD_BCRYPT => self::Bcrypt,
            default => null,
        };
    }
}
