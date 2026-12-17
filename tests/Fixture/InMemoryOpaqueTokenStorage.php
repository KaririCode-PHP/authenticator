<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;

/** Opaque tokens in an array, keyed by hash, with the hashes it was given recorded. */
final class InMemoryOpaqueTokenStorage implements OpaqueTokenStorage
{
    /** @var array<string, array{Identity, \DateTimeImmutable}> */
    public array $tokens = [];

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        $this->tokens[$tokenHash] = [$identity, $expiresAt];
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        return $this->tokens[$tokenHash][0] ?? null;
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        $identity = $this->find($tokenHash);
        unset($this->tokens[$tokenHash]);

        return $identity;
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        if (isset($this->tokens[$tokenHash])) {
            $this->tokens[$tokenHash][1] = $expiresAt;
        }
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        unset($this->tokens[$tokenHash]);
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        $this->tokens = array_filter($this->tokens, static fn(array $entry): bool => $entry[0]->subject !== $subject);
    }
}
