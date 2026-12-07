<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\BackupCodeStore;
use KaririCode\Authenticator\Contract\TotpSecretStore;

/** TOTP secrets and backup-code hashes in arrays. */
final class InMemoryMfaStore implements TotpSecretStore, BackupCodeStore
{
    /** @var array<string, string> */
    public array $secrets = [];

    /** @var array<string, list<string>> */
    public array $codes = [];

    public bool $loseConsumeRace = false;

    #[\Override]
    public function find(string $subject): ?string
    {
        return $this->secrets[$subject] ?? null;
    }

    #[\Override]
    public function save(string $subject, #[\SensitiveParameter] string $secret): void
    {
        $this->secrets[$subject] = $secret;
    }

    #[\Override]
    public function delete(string $subject): void
    {
        unset($this->secrets[$subject]);
    }

    #[\Override]
    public function hashes(string $subject): array
    {
        return $this->codes[$subject] ?? [];
    }

    #[\Override]
    public function consume(string $subject, string $hash): bool
    {
        $remaining = array_values(array_filter($this->hashes($subject), static fn(string $stored): bool => $stored !== $hash));
        $removed = count($remaining) < count($this->hashes($subject)) && !$this->loseConsumeRace;
        $this->codes[$subject] = $remaining;

        return $removed;
    }

    #[\Override]
    public function replace(string $subject, array $hashes): void
    {
        $this->codes[$subject] = $hashes;
    }
}
