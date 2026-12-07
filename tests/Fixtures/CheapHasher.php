<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\ValueObject\HashedPassword;

/** bcrypt at cost 4: real hashes, fast enough for suites that hash many codes. */
final class CheapHasher implements PasswordHasher
{
    public int $hashed = 0;

    public int $verified = 0;

    #[\Override]
    public function hash(#[\SensitiveParameter] string $plaintext): HashedPassword
    {
        ++$this->hashed;

        return new HashedPassword(password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 4]));
    }

    #[\Override]
    public function verify(#[\SensitiveParameter] string $plaintext, HashedPassword $hashed): bool
    {
        ++$this->verified;

        return password_verify($plaintext, $hashed->hash);
    }

    #[\Override]
    public function needsRehash(HashedPassword $hashed): bool
    {
        return password_needs_rehash($hashed->hash, PASSWORD_BCRYPT, ['cost' => 4]);
    }
}
