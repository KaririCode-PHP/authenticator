<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Remembers consumed token IDs so a captured token cannot be replayed.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the only stateful
 * collaborator of the pipeline; the state lives behind this contract.
 *
 * Spec v4.3.3: Contract. {@see consume()} must be atomic when shared across
 * workers (for example Redis SET NX EX); entries must expire after the
 * given TTL so memory stays bounded.
 *
 * Preconditions: ttl is at least 1 second; consume() must be atomic when the
 * store is shared between workers.
 *
 * Thread-safety: depends on the store; shared stores need an atomic
 * check-and-set (Redis SET NX EX).
 *
 * Side effects: consume() records the token ID.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
 *
 * $guard = new InMemoryReplayGuard();
 *
 * assert($guard->consume('jti-8f2c', 300) === true);
 * assert($guard->consume('jti-8f2c', 300) === false);   // replay
 * ```
 *
 * References: ADR-005; RFC 7519 §4.1.7.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7
 *
 * @api
 */
interface ReplayGuard
{
    /**
     * Marks a token ID as used.
     *
     * @param int $ttl Seconds to remember the ID (at least 1)
     * @return bool True on first use, false when the ID was already consumed
     */
    public function consume(string $jti, int $ttl): bool;
}
