<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;

/** A storage in which another process runs just before one call of this one; $calls counts the calls of this one. */
final class InterruptedTokenStorageFixture implements OpaqueTokenStorage
{
    public int $calls = 0;

    /** @param \Closure(): mixed $other */
    public function __construct(private readonly OpaqueTokenStorage $storage, private readonly int $before, private readonly \Closure $other) {}

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        $this->interrupt();
        $this->storage->store($tokenHash, $identity, $expiresAt);
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        $this->interrupt();

        return $this->storage->find($tokenHash);
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        $this->interrupt();

        return $this->storage->consume($tokenHash);
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        $this->interrupt();
        $this->storage->extend($tokenHash, $expiresAt);
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        $this->interrupt();
        $this->storage->delete($tokenHash);
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        $this->interrupt();
        $this->storage->deleteAll($subject);
    }

    private function interrupt(): void
    {
        if (++$this->calls === $this->before) {
            ($this->other)();
        }
    }
}
