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
 *     $codes->hashes('u-42');            // the unused hashes
 *     $codes->consume('u-42', $hash);    // true for one caller only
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
