<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\DecoyHasher;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\HashedPassword;

/**
 * Hashes passwords with Argon2id, the login layer's default.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the cost parameters are
 * fixed at construction; raising them makes needsRehash() true for the older
 * hashes, which a login then replaces.
 *
 * Spec v4.3.3: final service. The defaults are OWASP's first Argon2id
 * option (19 MiB, two passes, one lane); the bounds keep a misconfiguration
 * from turning hashing into a denial of service.
 *
 * Preconditions: memory 15360–524288 KiB, time 2–20, threads 1–64; PHP built
 * with Argon2 support (libargon2 or libsodium).
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Enum\HashAlgorithm;
 *
 * $hasher = new Argon2idHasher();   // m=19456, t=2, p=1
 *
 * $stored = $hasher->hash('correct horse battery staple');
 *
 * assert($hasher->verify('correct horse battery staple', $stored));
 * assert($stored->algorithm() === HashAlgorithm::Argon2id && !$hasher->needsRehash($stored));
 * ```
 *
 * References: ADR-012; OWASP Password Storage Cheat Sheet (Argon2id);
 * RFC 9106.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id
 *
 * @api
 */
final readonly class Argon2idHasher implements DecoyHasher
{
    /** The lengths that password_hash() gives the salt and the tag. */
    private const int SALT_BYTES = 16;

    private const int TAG_BYTES = 32;

    /** @var array{memory_cost: int, time_cost: int, threads: int} */
    private array $options;

    public function __construct(int $memoryCost = 19456, int $timeCost = 2, int $threads = 1)
    {
        self::bounded(parameter: 'memory cost (KiB)', value: $memoryCost, minimum: 15360, maximum: 524288);
        self::bounded(parameter: 'time cost', value: $timeCost, minimum: 2, maximum: 20);
        self::bounded(parameter: 'threads', value: $threads, minimum: 1, maximum: 64);

        $this->options = ['memory_cost' => $memoryCost, 'time_cost' => $timeCost, 'threads' => $threads];
    }

    #[\Override]
    public function hash(#[\SensitiveParameter] string $plaintext): HashedPassword
    {
        return new HashedPassword(password_hash($plaintext, PASSWORD_ARGON2ID, $this->options));
    }

    #[\Override]
    public function verify(#[\SensitiveParameter] string $plaintext, HashedPassword $hashed): bool
    {
        return password_verify($plaintext, $hashed->hash);
    }

    #[\Override]
    public function needsRehash(HashedPassword $hashed): bool
    {
        return password_needs_rehash($hashed->hash, PASSWORD_ARGON2ID, $this->options);
    }

    /** Random bytes in place of the salt and the tag: to check it takes the full work, to write it none. */
    #[\Override]
    public function decoy(): HashedPassword
    {
        return new HashedPassword(sprintf(
            '$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s',
            $this->options['memory_cost'],
            $this->options['time_cost'],
            $this->options['threads'],
            rtrim(base64_encode(random_bytes(self::SALT_BYTES)), '='),
            rtrim(base64_encode(random_bytes(self::TAG_BYTES)), '='),
        ));
    }

    private static function bounded(string $parameter, int $value, int $minimum, int $maximum): void
    {
        if ($value < $minimum || $value > $maximum) {
            throw InvalidPolicyException::outsideRange(policy: 'Argon2idHasher', setting: $parameter, minimum: $minimum, maximum: $maximum);
        }
    }
}
