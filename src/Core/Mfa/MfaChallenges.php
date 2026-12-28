<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use Psr\Clock\ClockInterface;

/**
 * Logins waiting on their second factor: the first-factor identity kept on
 * the server behind a short-lived random token.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the token storage and the clock are
 * injected.
 *
 * Spec v4.3.3: final service over {@see OpaqueTokenStorage}. The client
 * holds only 256 random bits; the identity never leaves the server, and the
 * storage sees only the token's SHA-256. redeem() ends the challenge for one
 * caller, so a code cannot finish the same login twice. The 4.1 challenge
 * token was the subject itself.
 *
 * Preconditions: 60 s <= lifetime <= 15 min; the storage holds challenges
 * only.
 *
 * Thread-safety: immutable; the storage carries the concurrency.
 *
 * Side effects: writes to the storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $challenges = new MfaChallenges(new InMemoryOpaqueTokenStorage(), lifetimeSeconds: 120);
 * $token = $challenges->issue($ana)->value;   // goes to the client
 *
 * assert($challenges->redeem($token)?->subject === 'u-42');
 * assert($challenges->redeem($token) === null);   // once only
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §5.1 (session secrets); CWE-294.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/session/
 *
 * @api
 */
final readonly class MfaChallenges
{
    public const string PREFIX = 'kmc_';

    public function __construct(
        private OpaqueTokenStorage $storage,
        private int $lifetimeSeconds = 300,
        private ?ClockInterface $clock = null,
    ) {
        if ($lifetimeSeconds < 60 || $lifetimeSeconds > 900) {
            throw InvalidPolicyException::outsideRange(policy: 'MfaChallenges', setting: 'lifetime (s)', minimum: 60, maximum: 900);
        }
    }

    public function issue(Identity $identity): AuthToken
    {
        $value = self::PREFIX . bin2hex(random_bytes(32));
        $expiresAt = new \DateTimeImmutable('@' . (($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp() + $this->lifetimeSeconds));
        $this->storage->store(tokenHash: hash('sha256', $value), identity: $identity, expiresAt: $expiresAt);

        return new AuthToken(value: $value, type: TokenType::Opaque, expiresAt: $expiresAt);
    }

    /** The identity waiting on the challenge; null when unknown, finished or expired. */
    public function pending(#[\SensitiveParameter] string $token): ?Identity
    {
        return str_starts_with($token, self::PREFIX) ? $this->storage->find(hash('sha256', $token)) : null;
    }

    /** Ends the challenge and hands its identity out, to one caller only. */
    public function redeem(#[\SensitiveParameter] string $token): ?Identity
    {
        return str_starts_with($token, self::PREFIX) ? $this->storage->consume(hash('sha256', $token)) : null;
    }
}
