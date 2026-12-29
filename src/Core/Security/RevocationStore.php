<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Contract\RevocationList;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use Psr\Clock\ClockInterface;

/**
 * The revocation list the login layer writes and every edge reads: revoked
 * and consumed token identifiers, per-subject cut-offs and revoked refresh
 * families.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the counters and the clock are
 * injected; any process sharing the counters sees the same revocations.
 *
 * Spec v4.3.3: final service implementing {@see RevocationList} (ADR-008),
 * so {@see \KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator}
 * applies it wherever tokens are verified (ADR-010 rule 3). A revoke-all
 * stores the instant it happened: tokens of the subject issued in an
 * earlier second fail, tokens issued from that second on pass, so a
 * session restarted right after a password change survives it.
 *
 * Preconditions: token identifiers are the verified jti; a token
 * identifier is kept until its token expires, a cut-off and a family for
 * the longest token lifetime (30 days), each with the greatest clock skew
 * a validator allows ({@see JwtValidationPolicy::MAX_CLOCK_SKEW}) on top:
 * until then an expired token can still be accepted.
 *
 * Thread-safety: immutable; the store carries the concurrency.
 *
 * Side effects: writes counters through the store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class () implements ClockInterface {
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('2026-12-01 12:00:00 UTC');
 *     }
 * };
 * $revocations = new RevocationStore(new InMemoryCounterStore($clock), $clock);
 * $issuedAt = $clock->now()->getTimestamp() - 60;
 *
 * $revocations->revokeAll('u-42');   // "log out everywhere"
 *
 * assert($revocations->isRevoked('jti-1', 'u-42', $issuedAt));
 * assert(!$revocations->isRevoked('jti-2', 'u-7', $issuedAt));
 * ```
 *
 * References: ADR-008, ADR-010 rule 3, ADR-012; RFC 7009 §2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7009#section-2
 *
 * @api
 */
final readonly class RevocationStore implements RevocationList
{
    /** How long a validator can accept the token that lives longest. */
    private const int LONGEST_SECONDS = TokenPolicy::MAX_LIFETIME_SECONDS + JwtValidationPolicy::MAX_CLOCK_SKEW;

    /** The longest a token of any issuer is remembered, 100 years: no store has to add a lifetime beyond the integers. */
    private const int MAX_SECONDS = 3_155_760_000;

    public function __construct(
        private CounterStore $counters,
        private ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool
    {
        return $this->isTokenRevoked($tokenId) || $issuedAt < $this->counters->get(self::key('subject', $subject));
    }

    /** Whether the token was revoked or consumed one by one; revoke-all cut-offs not included. */
    public function isTokenRevoked(string $tokenId): bool
    {
        return $this->counters->get(self::key('token', $tokenId)) > 0;
    }

    /** Revokes one token until no validator accepts it: its expiry plus the greatest clock skew. */
    public function revoke(string $tokenId, \DateTimeImmutable $expiresAt): void
    {
        $this->claim($tokenId, $expiresAt);
    }

    /** Revokes one token and returns true only for the first caller: single use without a race. */
    public function claim(string $tokenId, \DateTimeImmutable $expiresAt): bool
    {
        return $this->counters->increment(key: self::key('token', $tokenId), by: 1, ttlSeconds: $this->secondsAccepted($expiresAt)) === 1;
    }

    /** Revokes every token of the subject issued before the current second. */
    public function revokeAll(string $subject): void
    {
        $this->counters->put(key: self::key('subject', $subject), value: $this->now(), ttlSeconds: self::LONGEST_SECONDS);
    }

    public function revokeFamily(string $family): void
    {
        $this->counters->put(key: self::key('family', $family), value: 1, ttlSeconds: self::LONGEST_SECONDS);
    }

    public function isFamilyRevoked(string $family): bool
    {
        return $this->counters->get(self::key('family', $family)) > 0;
    }

    private static function key(string $kind, string $id): string
    {
        return 'auth.revoked.' . $kind . '.' . hash('sha256', $id);
    }

    /** Seconds from now until every validator refuses a token that ends at $expiresAt. */
    private function secondsAccepted(\DateTimeImmutable $expiresAt): int
    {
        return min(self::MAX_SECONDS, max(1, $expiresAt->getTimestamp() - $this->now() + JwtValidationPolicy::MAX_CLOCK_SKEW));
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }
}
