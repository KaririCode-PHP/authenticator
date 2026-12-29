<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\CounterStore;

/**
 * Counters in Redis, shared by every process of the application.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the CounterStore port over ext-redis;
 * the login layer never sees Redis.
 *
 * Spec v4.3.3: final adapter. increment() sends INCRBY and EXPIRE in one
 * MULTI/EXEC transaction, so the count and its expiry change together.
 *
 * Preconditions: ext-redis (suggested); a connected \Redis client; the
 * prefix keeps the keys apart from other applications on the same server.
 *
 * Thread-safety: immutable; share one connection per process.
 *
 * Side effects: Redis commands.
 *
 * Example:
 *
 * ```php
 * // illustrative: needs a running Redis server and the redis extension
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Integration\RedisCounterStore;
 *
 * $redis = new \Redis();
 * $redis->connect('127.0.0.1');
 * $counters = new RedisCounterStore($redis, prefix: 'shop:auth:');
 *
 * $lockout = new AccountLockout($counters);
 * $lockout->recordFailure('ana@example.com');   // counted by every process of the shop
 * ```
 *
 * References: ADR-012; Redis INCRBY, EXPIRE and MULTI.
 *
 * @see https://redis.io/docs/latest/commands/incrby/
 *
 * @api
 */
final readonly class RedisCounterStore implements CounterStore
{
    public function __construct(
        private \Redis $redis,
        private string $prefix = 'auth:',
    ) {}

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $this->redis->multi();
        $this->redis->incrBy($this->prefix . $key, $by);
        $this->redis->expire($this->prefix . $key, $ttlSeconds);

        return self::firstReply($this->redis->exec());
    }

    #[\Override]
    public function get(string $key): int
    {
        return self::integer($this->redis->get($this->prefix . $key));
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $this->redis->set($this->prefix . $key, (string) $value, ['ex' => $ttlSeconds]);
    }

    #[\Override]
    public function delete(string $key): void
    {
        $this->redis->del($this->prefix . $key);
    }

    /** The INCRBY reply of an EXEC, 0 when the transaction failed. */
    private static function firstReply(mixed $replies): int
    {
        return is_array($replies) ? self::integer($replies[0] ?? null) : 0;
    }

    private static function integer(mixed $reply): int
    {
        return is_int($reply) || (is_string($reply) && preg_match('/\A-?\d+\z/', $reply) === 1) ? (int) $reply : 0;
    }
}
