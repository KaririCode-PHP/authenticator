<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Contract\ReplayGuard;

/**
 * Consumed token IDs in the counters that the processes of the application
 * share.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a ReplayGuard over the CounterStore
 * port, so the store that serves the lockout serves the replay check too.
 *
 * Spec v4.3.3: final service. An ID is accepted when its increment answers 1,
 * which an atomic store gives to one caller only. Any other answer refuses
 * the token, 0 included: RedisCounterStore gives it when Redis did not run
 * the transaction. The key holds the SHA-256 of the ID, so an issuer that
 * writes long or strange IDs reaches no limit of the store.
 *
 * Preconditions: a store that every process shares and whose increment() is
 * atomic; ttl is at least 1 second.
 *
 * Thread-safety: as the store.
 *
 * Side effects: consume() counts the ID, and each later attempt remembers it
 * for $ttl seconds more.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\CounterReplayGuard;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $guard = new CounterReplayGuard(new InMemoryCounterStore());   // RedisCounterStore or PdoCounterStore across processes
 *
 * assert($guard->consume('jti-8f2c', 300));
 * assert(!$guard->consume('jti-8f2c', 300));   // replay
 * ```
 *
 * References: ADR-018; RFC 7519 §4.1.7; CWE-367.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7
 *
 * @api
 */
final readonly class CounterReplayGuard implements ReplayGuard
{
    public function __construct(private CounterStore $counters) {}

    #[\Override]
    public function consume(string $jti, int $ttl): bool
    {
        return $this->counters->increment(key: 'auth.replay.' . hash('sha256', $jti), by: 1, ttlSeconds: max(1, $ttl)) === 1;
    }
}
