<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\ReplayGuard;
use Psr\Clock\ClockInterface;

/**
 * Per-process memory of consumed token IDs.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the one mutable object in
 * the package; its state is private and only changes through consume().
 *
 * Spec v4.3.3: Entity (mutable state behind methods). Suitable for a single
 * long-running worker or tests. Under PHP-FPM every worker has its own
 * memory, so replays are only caught inside one process — use a shared
 * ReplayGuard (Redis SET NX EX, database unique key) there. Expired
 * entries are evicted every 100 calls, so memory stays proportional to
 * the number of live tokens.
 *
 * Preconditions: per process only; under PHP-FPM use a shared ReplayGuard.
 *
 * Thread-safety: not synchronized: one instance per worker.
 *
 * Side effects: consume() writes to process memory and evicts expired
 * entries every 100 calls.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
 *
 * $guard = new InMemoryReplayGuard();
 *
 * assert($guard->consume('jti-1', 60));
 * assert(!$guard->consume('jti-1', 60));
 * assert($guard->size() === 1);
 * ```
 *
 * References: ADR-005; RFC 7519 §4.1.7.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7
 *
 * @api
 */
final class InMemoryReplayGuard implements ReplayGuard
{
    private const int CLEANUP_INTERVAL = 100;

    /** @var array<string, int> jti => expiry timestamp */
    private array $consumed = [];

    private int $callsSinceCleanup = 0;

    public function __construct(
        private readonly ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function consume(string $jti, int $ttl): bool
    {
        $now = $this->clock === null ? time() : $this->clock->now()->getTimestamp();

        if (++$this->callsSinceCleanup >= self::CLEANUP_INTERVAL) {
            $this->callsSinceCleanup = 0;
            $this->evictExpired($now);
        }

        if (isset($this->consumed[$jti]) && $this->consumed[$jti] > $now) {
            return false;
        }

        $this->consumed[$jti] = $now + min(max(1, $ttl), PHP_INT_MAX - $now);

        return true;
    }

    /** Entries currently remembered, expired ones included until the next cleanup. */
    public function size(): int
    {
        return count($this->consumed);
    }

    private function evictExpired(int $now): void
    {
        $this->consumed = array_filter($this->consumed, static fn(int $expiresAt): bool => $expiresAt > $now);
    }
}
