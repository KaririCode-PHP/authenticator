<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\ConfigurationException;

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
 *     new SessionPolicy(idleSeconds: 900, absoluteSeconds: 28800); // 15 min idle, 8 h total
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
            throw ConfigurationException::invalidPolicy(
                'SessionPolicy',
                sprintf('timeouts need 60 <= idle <= absolute <= %d seconds, %d and %d given', TokenPolicy::MAX_LIFETIME_SECONDS, $idleSeconds, $absoluteSeconds),
            );
        }
    }
}
