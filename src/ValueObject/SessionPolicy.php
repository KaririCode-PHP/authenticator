<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\InvalidPolicyException;

/**
 * How long a server-side session lives: idle and in total.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated at construction.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The idle timeout slides with
 * every resumed request; the absolute timeout counts from the login
 * (`auth_time`) and never moves.
 *
 * Preconditions: 60 s <= idle <= absolute <= 30 days.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\Sessions;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use KaririCode\Authenticator\ValueObject\SessionPolicy;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class implements ClockInterface {
 *     public function now(): DateTimeImmutable { return new DateTimeImmutable('2027-01-04 10:00'); }
 * };
 * $policy = new SessionPolicy(idleSeconds: 900, absoluteSeconds: 28800);   // 15 min, 8 h
 * $sessions = new Sessions(new InMemoryOpaqueTokenStorage($clock), $policy, $clock);
 *
 * $token = $sessions->start(new Identity('u-42', AuthenticationScheme::Password));
 *
 * assert($token->expiresAt->format('H:i') === '10:15');
 * ```
 *
 * References: ADR-012; OWASP Session Management Cheat Sheet (session
 * expiration).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-expiration
 *
 * @api
 */
final readonly class SessionPolicy
{
    public function __construct(
        public int $idleSeconds = 1800,
        public int $absoluteSeconds = 86400,
    ) {
        if ($idleSeconds < 60 || $idleSeconds > $absoluteSeconds || $absoluteSeconds > TokenPolicy::MAX_LIFETIME_SECONDS) {
            throw InvalidPolicyException::sessionTimeoutsOutOfOrder(TokenPolicy::MAX_LIFETIME_SECONDS);
        }
    }
}
