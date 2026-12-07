<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\UserProvider;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\UserAccount;

/** Accounts in an array, found by principal or subject; hash updates are recorded. */
final class InMemoryUserProvider implements UserProvider
{
    /** @var array<string, string> hashes written by updatePasswordHash(), by subject */
    public array $updatedHashes = [];

    /** @var list<string> principals looked up */
    public array $lookups = [];

    /**
     * @param array<string, UserAccount> $accounts by principal
     */
    public function __construct(public array $accounts = []) {}

    #[\Override]
    public function findByPrincipal(string $principal): ?UserAccount
    {
        $this->lookups[] = $principal;

        return $this->accounts[$principal] ?? null;
    }

    #[\Override]
    public function findBySubject(string $subject): ?UserAccount
    {
        return array_find($this->accounts, static fn(UserAccount $account): bool => $account->subject === $subject);
    }

    #[\Override]
    public function updatePasswordHash(string $subject, HashedPassword $hash): void
    {
        $this->updatedHashes[$subject] = $hash->hash;
    }
}
