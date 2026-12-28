<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\InvalidPolicyException;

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
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Session\RememberMe;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use KaririCode\Authenticator\ValueObject\RememberMePolicy;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class implements ClockInterface {
 *     public function now(): DateTimeImmutable { return new DateTimeImmutable('2027-01-04 10:00'); }
 * };
 * $rememberMe = new RememberMe(
 *     new InMemoryOpaqueTokenStorage($clock),
 *     new RevocationStore(new InMemoryCounterStore($clock), $clock),
 *     new RememberMePolicy(lifetimeSeconds: 1_209_600, graceSeconds: 10),
 *     $clock,
 * );
 *
 * $token = $rememberMe->issue(new Identity('u-42', AuthenticationScheme::Password));
 *
 * assert($token->expiresAt->format('Y-m-d') === '2027-01-18');   // 14 days
 * ```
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
        if ($lifetimeSeconds < 60 || $lifetimeSeconds > TokenPolicy::MAX_LIFETIME_SECONDS) {
            throw InvalidPolicyException::outsideRange(policy: 'RememberMePolicy', setting: 'lifetime (s)', minimum: 60, maximum: TokenPolicy::MAX_LIFETIME_SECONDS);
        }

        if ($graceSeconds < 0 || $graceSeconds > self::MAX_GRACE_SECONDS) {
            throw InvalidPolicyException::outsideRange(policy: 'RememberMePolicy', setting: 'grace period (s)', minimum: 0, maximum: self::MAX_GRACE_SECONDS);
        }
    }
}
