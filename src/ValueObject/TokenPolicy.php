<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\InvalidPolicyException;

/**
 * How long access and refresh tokens live and which identity claims an
 * access token carries.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated at construction;
 * issuers read it.
 *
 * Spec v4.3.3: Value Object (`final readonly`). An access token carries the
 * subject, the roles, the scopes (as `scope`) and only the identity claims
 * listed here, so an application claim never reaches a token by accident.
 *
 * Preconditions: 1 s <= access < refresh <= 30 days; the copied claims are
 * not registered JWT claims.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Token\OpaqueTokens;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 * use KaririCode\Authenticator\ValueObject\TokenPolicy;
 *
 * $policy = new TokenPolicy(
 *     accessSeconds: 300,
 *     refreshSeconds: 604_800,
 *     copiedClaims: ['tid', 'email', 'auth_time', 'name'],
 * );
 * $tokens = new OpaqueTokens(new InMemoryOpaqueTokenStorage(), $policy);
 * $pair = $tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password));
 *
 * assert($pair->accessToken->remainingSeconds(new DateTimeImmutable()) <= 300);
 * ```
 *
 * References: ADR-012; RFC 9068 §2.2 (claims of a JWT access token).
 *
 * @see https://www.rfc-editor.org/rfc/rfc9068#section-2.2
 *
 * @api
 */
final readonly class TokenPolicy
{
    public const int MAX_LIFETIME_SECONDS = 2_592_000;

    private const array REGISTERED = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'roles', 'scope', 'fam'];

    /**
     * @param list<string> $copiedClaims Identity claims an access token carries
     */
    public function __construct(
        public int $accessSeconds = 900,
        public int $refreshSeconds = 1_209_600,
        public array $copiedClaims = ['tid', 'email', 'auth_time'],
    ) {
        if ($accessSeconds < 1 || $accessSeconds >= $refreshSeconds || $refreshSeconds > self::MAX_LIFETIME_SECONDS) {
            throw InvalidPolicyException::tokenLifetimesOutOfOrder(self::MAX_LIFETIME_SECONDS);
        }

        $reserved = array_values(array_intersect($copiedClaims, self::REGISTERED));
        if ($reserved !== []) {
            throw InvalidPolicyException::reservedClaim($reserved[0]);
        }
    }
}
