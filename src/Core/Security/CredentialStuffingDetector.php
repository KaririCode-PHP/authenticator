<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Contract\Resilience\RateLimitDecision;
use KaririCode\Contract\Resilience\RateLimiter;

/**
 * Flags an address that tries many different principals: the signature of
 * credential stuffing, which per-account lockout does not see.
 *
 * ARFA 1.3 P2 (Explicit Dependency): two kariricode/contract rate limiters
 * carry the counting; the detector only decides which keys they count.
 *
 * Spec v4.3.3: final service. The first limiter admits one attempt per
 * address and principal in its window, so only a principal new to the
 * address reaches the second, whose quota is the number of distinct
 * principals an address may try; an exhausted quota makes it suspicious.
 * An IPv6 client counts by its /64 ({@see ClientNetwork}).
 *
 * Preconditions: $newPairs has a quota of one per window; an empty address
 * is never counted or flagged.
 *
 * Thread-safety: immutable; the limiters carry the concurrency.
 *
 * Side effects: consumes rate-limiter quota.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\CredentialStuffingDetector;
 * use KaririCode\Contract\Resilience\RateLimitDecision;
 * use KaririCode\Contract\Resilience\RateLimiter;
 *
 * $window = new class () implements RateLimiter {
 *     private array $used = [];
 *
 *     public function attempt(string $key, int $cost = 1): RateLimitDecision
 *     {
 *         $decision = $this->peek($key);
 *         $this->used[$key] = ($this->used[$key] ?? 0) + ($decision->allowed ? $cost : 0);
 *
 *         return $decision;
 *     }
 *
 *     public function peek(string $key): RateLimitDecision
 *     {
 *         return new class (($this->used[$key] ?? 0) < 2) implements RateLimitDecision {
 *             public int $limit = 2;
 *             public int $remaining = 0;
 *             public int $retryAfter = 0;
 *             public int $resetAfter = 0;
 *
 *             public function __construct(public bool $allowed) {}
 *         };
 *     }
 *
 *     public function reset(string $key): void
 *     {
 *         unset($this->used[$key]);
 *     }
 * };
 * $detector = new CredentialStuffingDetector(newPairs: $window, distinctPrincipals: $window);
 * foreach (['ana@example.com', 'bia@example.com'] as $principal) {
 *     $detector->recordAttempt('203.0.113.7', $principal);
 * }
 *
 * assert($detector->isSuspicious('203.0.113.7'));
 * ```
 *
 * References: ADR-007 (rate limiter port), ADR-012, ADR-016; OWASP Credential
 * Stuffing Prevention Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
 *
 * @api
 */
final readonly class CredentialStuffingDetector
{
    public function __construct(
        private RateLimiter $newPairs,
        private RateLimiter $distinctPrincipals,
    ) {}

    public function recordAttempt(string $ipAddress, string $principal): void
    {
        if ($ipAddress !== '' && $this->newPairs->attempt(self::pairKey($ipAddress, $principal))->allowed) {
            $this->distinctPrincipals->attempt(self::addressKey($ipAddress));
        }
    }

    public function isSuspicious(string $ipAddress): bool
    {
        return $this->decision($ipAddress)?->allowed === false;
    }

    /** The verdict on the address as a rate limit, refused once it reached too many principals; null without an address. */
    public function decision(string $ipAddress): ?RateLimitDecision
    {
        return $ipAddress === '' ? null : $this->distinctPrincipals->peek(self::addressKey($ipAddress));
    }

    public function reset(string $ipAddress): void
    {
        if ($ipAddress !== '') {
            $this->distinctPrincipals->reset(self::addressKey($ipAddress));
        }
    }

    private static function pairKey(string $ipAddress, string $principal): string
    {
        return 'auth.stuffing.pair.' . hash('sha256', ClientNetwork::of($ipAddress) . "\0" . $principal);
    }

    private static function addressKey(string $ipAddress): string
    {
        return 'auth.stuffing.address.' . hash('sha256', ClientNetwork::of($ipAddress));
    }
}
