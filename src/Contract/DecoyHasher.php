<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\ValueObject\HashedPassword;

/**
 * A password hasher that writes a decoy without the cost of a hash.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): every decoy is a new value,
 * made from the cost parameters that the hasher holds.
 *
 * Spec v4.3.3: contract, optional beside {@see PasswordHasher}. PasswordProvider
 * checks a password for an unknown account against a decoy, so that the
 * refusal takes as long as one for a wrong password. A process that serves one
 * request needs a new decoy every time; with a hasher that does not implement
 * this contract the provider hashes one, which every login then pays for.
 *
 * Preconditions: verify() costs the same against a decoy as against a hash of
 * hash(), and no password matches a decoy.
 *
 * Thread-safety: implementations hold no mutable state.
 *
 * Side effects: reads random bytes.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 *
 * $hasher = new Argon2idHasher();
 * $decoy = $hasher->decoy();
 *
 * assert(!$hasher->needsRehash($decoy));   // the parameters are those of $hasher
 * assert(!$hasher->verify('correct horse battery staple', $decoy));
 * ```
 *
 * References: ADR-012; CWE-208 (observable timing discrepancy).
 *
 * @see https://cwe.mitre.org/data/definitions/208.html
 *
 * @api
 */
interface DecoyHasher extends PasswordHasher
{
    /** A hash with the parameters of this hasher that no password matches. */
    public function decoy(): HashedPassword;
}
