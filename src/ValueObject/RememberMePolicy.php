<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * How long a "remember me" token lives, and how long a token that was just
 * replaced keeps working for requests already in flight.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated at construction.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The grace period covers a
 * browser that sends several requests with the same cookie at once: within
 * it the replaced token still restores the login; after it, the token coming
 * back revokes its family. Zero turns the grace period off.
 *
 * Preconditions: 60 s <= lifetime <= 30 days; 0 <= grace <= 60 s.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     new RememberMePolicy(lifetimeSeconds: 1_209_600, graceSeconds: 10); // 14 days
 *
 * References: ADR-012; NIST SP 800-63B-4 §2 (reauthentication at AAL1: at
 * most 30 days); Okta refresh token rotation (30-second default grace).
 *
 * @see https://developer.okta.com/docs/guides/refresh-tokens/refresh-token-rotation/
 *
 * @api
 */
final readonly class RememberMePolicy
{
    public const int MAX_GRACE_SECONDS = 60;

    public function __construct(
        public int $lifetimeSeconds = TokenPolicy::MAX_LIFETIME_SECONDS,
        public int $graceSeconds = 30,
    ) {
        if ($lifetimeSeconds < 60 || $lifetimeSeconds > TokenPolicy::MAX_LIFETIME_SECONDS || $graceSeconds < 0 || $graceSeconds > self::MAX_GRACE_SECONDS) {
            throw ConfigurationException::invalidPolicy(
                'RememberMePolicy',
                sprintf(
                    'the lifetime must be between 60 and %d seconds and the grace period between 0 and %d, %d and %d given',
                    TokenPolicy::MAX_LIFETIME_SECONDS,
                    self::MAX_GRACE_SECONDS,
                    $lifetimeSeconds,
                    $graceSeconds,
                ),
            );
        }
    }
}
