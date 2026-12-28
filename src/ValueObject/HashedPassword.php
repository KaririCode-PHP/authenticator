<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Enum\HashAlgorithm;
use KaririCode\Authenticator\Exception\InvalidValueException;

/**
 * A stored password hash, as password_hash() wrote it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the hash is the whole value;
 * its algorithm and parameters are read from it, never stored beside it.
 *
 * Spec v4.3.3: Value Object (`final readonly`). Any hash password_verify()
 * understands is accepted, so a legacy hash still verifies and is replaced
 * by the hasher's current one on the next login.
 *
 * Preconditions: the value is a password_hash() hash; anything else is a
 * InvalidValueException (8882).
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\HashAlgorithm;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 *
 * $stored = password_hash('a long passphrase', PASSWORD_ARGON2ID);
 *
 * $hash = new HashedPassword($stored);
 *
 * assert($hash->algorithm() === HashAlgorithm::Argon2id);
 * ```
 *
 * References: ADR-005 (redaction), ADR-012; OWASP Password Storage Cheat
 * Sheet.
 *
 * @see https://www.php.net/manual/en/function.password-get-info.php
 *
 * @api
 */
final readonly class HashedPassword
{
    public function __construct(
        #[\SensitiveParameter]
        public string $hash,
    ) {
        if (password_get_info($hash)['algo'] === null) {
            throw InvalidValueException::notAPasswordHash();
        }
    }

    /** The algorithm, or null for one the login layer only verifies. */
    public function algorithm(): ?HashAlgorithm
    {
        return HashAlgorithm::of($this->hash);
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['algorithm' => $this->algorithm()->name ?? 'other', 'hash' => '[REDACTED]'];
    }
}
