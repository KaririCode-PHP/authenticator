<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use Psr\Clock\ClockInterface;

/**
 * Opaque tokens, sessions and device tokens in Redis, with an index per
 * subject so that a revoke-all reaches every live token.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the OpaqueTokenStorage port over
 * ext-redis.
 *
 * Spec v4.3.3: final adapter. Each token is a key holding its identity as
 * JSON ({@see IdentityCodec}), with the token's lifetime as TTL. A sorted
 * set per subject holds the token hashes scored by expiry; every store()
 * drops the expired ones, so the index stays as small as the live tokens.
 * consume() reads and deletes in one MULTI/EXEC and returns the identity only
 * when this call deleted the key; extend() moves the TTL and the score of an
 * existing token and never recreates one. deleteAll() removes the tokens it
 * read and their index entries until it reads none, so it also reaches a token
 * that is stored while it runs.
 *
 * Preconditions: ext-redis (suggested); a connected \Redis client; a prefix
 * that keeps the keys apart from other data. A lifetime longer than
 * TokenPolicy::MAX_LIFETIME_SECONDS is cut to it, so the index always
 * outlives its tokens.
 *
 * Thread-safety: immutable; share one connection per process.
 *
 * Side effects: Redis commands.
 *
 * Example:
 *
 * ```php
 * // illustrative: needs a running Redis server and the redis extension
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\Sessions;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\RedisOpaqueTokenStorage;
 *
 * $redis = new \Redis();
 * $redis->connect('127.0.0.1');
 * $sessions = new Sessions(new RedisOpaqueTokenStorage($redis, prefix: 'shop:sessions:'));
 *
 * $token = $sessions->start(new Identity('u-42', AuthenticationScheme::Password));
 * $sessions->endAll('u-42');   // the per-subject index reaches every live token
 * ```
 *
 * References: ADR-012, ADR-016; Redis transactions, sorted sets and key expiry.
 *
 * @see https://redis.io/docs/latest/develop/interact/transactions/
 *
 * @api
 */
final readonly class RedisOpaqueTokenStorage implements OpaqueTokenStorage
{
    /** Where deleteAll() stops: a server that takes no writes would show the same tokens for ever. */
    private const int MAX_PASSES = 10;

    public function __construct(
        private \Redis $redis,
        private string $prefix = 'auth:token:',
        private ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        $index = $this->indexKey($identity->subject);
        $now = $this->now();
        $ttl = self::ttl($expiresAt, $now);
        $this->redis->multi();
        $this->redis->set($this->prefix . $tokenHash, IdentityCodec::encode($identity), ['ex' => $ttl]);
        $this->redis->zAdd($index, $now + $ttl, $tokenHash);
        $this->redis->zRemRangeByScore($index, '-inf', (string) $now);
        $this->redis->expire($index, TokenPolicy::MAX_LIFETIME_SECONDS);
        $this->redis->exec();
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        return IdentityCodec::decode($this->redis->get($this->prefix . $tokenHash));
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        $this->redis->multi();
        $this->redis->get($this->prefix . $tokenHash);
        $this->redis->del($this->prefix . $tokenHash);

        return self::consumed($this->redis->exec());
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        $identity = $this->find($tokenHash);
        if ($identity === null) {
            return;
        }

        $index = $this->indexKey($identity->subject);
        $now = $this->now();
        $ttl = self::ttl($expiresAt, $now);
        $this->redis->multi();
        $this->redis->expire($this->prefix . $tokenHash, $ttl);
        $this->redis->zAdd($index, $now + $ttl, $tokenHash);
        $this->redis->expire($index, TokenPolicy::MAX_LIFETIME_SECONDS);
        $this->redis->exec();
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        $this->redis->del($this->prefix . $tokenHash);
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        $index = $this->indexKey($subject);
        for ($pass = 0; $pass < self::MAX_PASSES; ++$pass) {
            $hashes = self::hashes($this->redis->zRange($index, 0, -1));
            if ($hashes === []) {
                return;
            }

            $this->redis->del(array_map(fn(string $tokenHash): string => $this->prefix . $tokenHash, $hashes));
            // Only what was read leaves the index: a token stored meanwhile stays in reach of the next read.
            $this->redis->zRem($index, ...$hashes);
        }
    }

    /** The identity of an EXEC [GET, DEL] when the DEL removed the key. */
    private static function consumed(mixed $replies): ?Identity
    {
        return is_array($replies) && ($replies[1] ?? null) === 1 ? IdentityCodec::decode($replies[0] ?? null) : null;
    }

    /**
     * @return list<string>
     */
    private static function hashes(mixed $members): array
    {
        return is_array($members) ? array_values(array_filter($members, 'is_string')) : [];
    }

    private function indexKey(string $subject): string
    {
        return $this->prefix . 'subject:' . hash('sha256', $subject);
    }

    /** Seconds until the expiry: at least 1, at most the longest token lifetime. */
    private static function ttl(\DateTimeImmutable $expiresAt, int $now): int
    {
        return min(TokenPolicy::MAX_LIFETIME_SECONDS, max(1, $expiresAt->getTimestamp() - $now));
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }
}
