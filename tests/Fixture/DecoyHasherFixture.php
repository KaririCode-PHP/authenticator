<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\DecoyHasher;
use KaririCode\Authenticator\ValueObject\HashedPassword;

/** CheapHasher with a decoy that it does not have to hash; the inner hasher counts the calls. */
final readonly class DecoyHasherFixture implements DecoyHasher
{
    public function __construct(public CheapHasher $calls = new CheapHasher()) {}

    #[\Override]
    public function hash(#[\SensitiveParameter] string $plaintext): HashedPassword
    {
        return $this->calls->hash($plaintext);
    }

    #[\Override]
    public function verify(#[\SensitiveParameter] string $plaintext, HashedPassword $hashed): bool
    {
        return $this->calls->verify($plaintext, $hashed);
    }

    #[\Override]
    public function needsRehash(HashedPassword $hashed): bool
    {
        return $this->calls->needsRehash($hashed);
    }

    #[\Override]
    public function decoy(): HashedPassword
    {
        return new HashedPassword('$2y$04$' . str_repeat('.', 53));
    }
}
