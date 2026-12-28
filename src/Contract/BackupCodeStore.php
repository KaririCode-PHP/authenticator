<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Where each subject's unused backup codes live, as password hashes.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; a table of hashes per
 * account.
 *
 * Spec v4.3.3: contract. consume() removes one hash atomically and says
 * whether this call removed it, so a code passes once even under concurrent
 * requests (CWE-362).
 *
 * Preconditions: only hashes are stored; replace() swaps the whole set.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: consume() and replace() write to the store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\BackupCodeStore;
 * use KaririCode\Authenticator\Core\Mfa\BackupCodeMfaProvider;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 *
 * $codes = new class () implements BackupCodeStore {
 *     private array $hashes = [];
 *
 *     public function hashes(string $subject): array
 *     {
 *         return $this->hashes[$subject] ?? [];
 *     }
 *
 *     public function consume(string $subject, string $hash): bool
 *     {
 *         $left = array_values(array_diff($this->hashes($subject), [$hash]));
 *         $used = count($left) < count($this->hashes($subject));
 *         $this->hashes[$subject] = $left;
 *
 *         return $used;
 *     }
 *
 *     public function replace(string $subject, array $hashes): void
 *     {
 *         $this->hashes[$subject] = $hashes;
 *     }
 * };
 *
 * $hasher = new Argon2idHasher();
 * $codes->replace('u-42', [$hasher->hash('3f2a91c077de0b14')->hash]);
 * $provider = new BackupCodeMfaProvider($codes, $hasher);
 *
 * assert($provider->verify('u-42', '3f2a-91c0-77de-0b14'));
 * assert(!$provider->verify('u-42', '3f2a-91c0-77de-0b14'));   // single use
 * ```
 *
 * References: ADR-012; CWE-362.
 *
 * @see https://cwe.mitre.org/data/definitions/362.html
 *
 * @api
 */
interface BackupCodeStore
{
    /** @return list<string> */
    public function hashes(string $subject): array;

    /** Removes the hash; true when this call removed it. */
    public function consume(string $subject, string $hash): bool;

    /**
     * @param list<string> $hashes
     */
    public function replace(string $subject, array $hashes): void;
}
