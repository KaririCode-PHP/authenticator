<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use Psr\Clock\ClockInterface;

/** A storage that keeps every rule but the one of its fault. */
final class FaultyTokenStorage implements OpaqueTokenStorage
{
    /** @var array<string, Identity> */
    private array $seen = [];

    /** @var list<string> */
    private array $subjects = [];

    public function __construct(private readonly OpaqueTokenStorage $storage, private readonly ClockInterface $clock, private readonly string $fault) {}

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        $this->seen[$tokenHash] = $identity;
        $this->subjects[] = $identity->subject;
        $kept = $this->fault === 'forgets the claims' ? new Identity($identity->subject, AuthenticationScheme::Password) : $identity;
        $this->storage->store(tokenHash: $tokenHash, identity: $kept, expiresAt: $this->expiry($expiresAt));
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        return $this->storage->find($tokenHash) ?? ($this->fault === 'answers for nothing' ? new Identity('nobody', AuthenticationScheme::Password) : null);
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        return $this->fault === 'consumes again' ? $this->storage->find($tokenHash) : $this->storage->consume($tokenHash);
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        if ($this->fault === 'extends nothing') {
            return;
        }

        if ($this->fault === 'revives' && isset($this->seen[$tokenHash]) && $this->storage->find($tokenHash) === null) {
            $this->storage->store(tokenHash: $tokenHash, identity: $this->seen[$tokenHash], expiresAt: $expiresAt);
        }

        $this->storage->extend($tokenHash, $expiresAt);
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        if ($this->fault !== 'deletes nothing') {
            $this->storage->delete($tokenHash);
        }
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        foreach ($this->fault === 'deletes everyone' ? array_unique($this->subjects) : [$subject] as $each) {
            $this->storage->deleteAll($each);
        }
    }

    private function expiry(\DateTimeImmutable $expiresAt): \DateTimeImmutable
    {
        $seconds = $expiresAt->getTimestamp() - $this->clock->now()->getTimestamp();

        return match (true) {
            $this->fault === 'refuses a long lifetime' && $seconds > 2_592_000 => $expiresAt->modify('-10 years'),
            $this->fault === 'expires early' => $expiresAt->modify('-1 second'),
            $this->fault === 'never expires' => $expiresAt->modify('+1 year'),
            default => $expiresAt,
        };
    }
}
