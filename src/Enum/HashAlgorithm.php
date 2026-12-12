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
 *     HashAlgorithm::of($storedHash); // HashAlgorithm::Bcrypt for "$2y$12$…"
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
