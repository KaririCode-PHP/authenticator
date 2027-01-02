<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Integer counters with an expiry, shared by every process that serves the
 * application: failed logins, consumed token identifiers, used one-time
 * codes, revocation generations.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; Redis, a database or the
 * in-memory store of a single process implements it.
 *
 * Spec v4.3.3: contract. Values are integers only, so nothing is
 * serialized and nothing can come back unreadable.
 *
 * Preconditions: increment() is atomic across processes (Redis INCRBY, an
 * UPDATE … SET n = n + ?), never a read followed by a write (CWE-367); a key
 * expires $ttlSeconds after the last increment() or put(). That can be more
 * than 30 days: RevocationStore asks for 30 days and 300 seconds, and for 100
 * years at most. A store that reads a great number as a date, as Memcached
 * does, has to be given time() + $ttlSeconds. $by can be negative and take a
 * value below zero: AccountLockout gives a check back with -1.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: writes to the backing store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $counters = new InMemoryCounterStore();
 *
 * assert($counters->increment('otp.claimed.42', 1, ttlSeconds: 90) === 1);   // first use
 * assert($counters->increment('otp.claimed.42', 1, ttlSeconds: 90) === 2);   // a replay
 *
 * $counters->delete('otp.claimed.42');
 * assert($counters->get('otp.claimed.42') === 0);
 * ```
 *
 * References: ADR-012; CWE-367 (time-of-check time-of-use).
 *
 * @see https://cwe.mitre.org/data/definitions/367.html
 *
 * @api
 */
interface CounterStore
{
    /** Adds $by, which can be negative, and returns the new value; the key then expires $ttlSeconds later. */
    public function increment(string $key, int $by, int $ttlSeconds): int;

    /** The value, or 0 when the key is missing or expired. */
    public function get(string $key): int;

    /** Replaces the value; the key then expires $ttlSeconds later. */
    public function put(string $key, int $value, int $ttlSeconds): void;

    public function delete(string $key): void;
}
