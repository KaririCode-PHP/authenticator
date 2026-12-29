<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use Psr\Clock\ClockInterface;

/**
 * Opaque tokens, sessions and device tokens kept in the memory of one
 * process, for tests, CLI tools and single-process servers.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the clock is injected, so expiry is
 * testable without sleeping.
 *
 * Spec v4.3.3: final adapter with instance state (no static state). Several
 * processes need a shared store such as {@see PdoOpaqueTokenStorage} or
 * {@see RedisOpaqueTokenStorage}.
 *
 * Preconditions: one process; an expired entry reads as absent, and is
 * dropped when read or every 100 stores.
 *
 * Thread-safety: not for concurrent use across threads or processes.
 *
 * Side effects: mutates its own entries.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\Sessions;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $storage = new InMemoryOpaqueTokenStorage();
 * $sessions = new Sessions($storage);
 *
 * $token = $sessions->start(new Identity('u-42', AuthenticationScheme::Password));
 * assert($sessions->resume($token->value)?->subject === 'u-42');
 *
 * $sessions->endAll('u-42');
 * assert($storage->size() === 0);
 * ```
 *
 * References: ADR-012, ADR-016.
 *
 * @see https://www.php-fig.org/psr/psr-20/
 *
 * @api
 */
final class InMemoryOpaqueTokenStorage implements OpaqueTokenStorage
{
    private const int CLEANUP_INTERVAL = 100;

    /** @var array<string, array{Identity, int}> identity and expiry (Unix seconds) per hash */
    private array $entries = [];

    private int $storesSinceCleanup = 0;

    public function __construct(private readonly ?ClockInterface $clock = null) {}

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        if (++$this->storesSinceCleanup >= self::CLEANUP_INTERVAL) {
            $this->storesSinceCleanup = 0;
            $now = $this->now();
            $this->entries = array_filter($this->entries, static fn(array $entry): bool => $entry[1] > $now);
        }

        $this->entries[$tokenHash] = [$identity, $expiresAt->getTimestamp()];
    }

    /** Entries currently held, expired ones included until the next cleanup. */
    public function size(): int
    {
        return count($this->entries);
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        $entry = $this->entries[$tokenHash] ?? null;
        if ($entry === null || $entry[1] <= $this->now()) {
            unset($this->entries[$tokenHash]);

            return null;
        }

        return $entry[0];
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        $identity = $this->find($tokenHash);
        unset($this->entries[$tokenHash]);

        return $identity;
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        if ($this->find($tokenHash) !== null) {
            $this->entries[$tokenHash][1] = $expiresAt->getTimestamp();
        }
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        unset($this->entries[$tokenHash]);
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        $this->entries = array_filter($this->entries, static fn(array $entry): bool => $entry[0]->subject !== $subject);
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }
}
