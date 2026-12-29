<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Session;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use Psr\Clock\ClockInterface;

/**
 * Devices where a subject completed a second factor and chose not to be
 * asked for it again for a while.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the token storage and the clock are
 * injected.
 *
 * Spec v4.3.3: final service. A trusted device holds a random token bound to
 * the subject, stored by SHA-256, and it vouches for that subject only. The
 * 4.1 registry fingerprinted the IP address and the user agent, which every
 * browser of the same make behind the same address shared. A login that
 * skips the second factor this way stays at AuthenticationLevel::Password:
 * NIST SP 800-63B-4 §5.1 does not let a "remember my browser" feature stand
 * in for an authenticator.
 *
 * Preconditions: the token travels in a Secure, HttpOnly cookie; it lets a
 * login skip the second-factor prompt, never the password; the storage
 * holds device tokens only, since forgetAll() removes every token of the
 * subject in it; 60 s <= lifetime <= 30 days.
 *
 * Thread-safety: immutable; the storage carries the concurrency.
 *
 * Side effects: writes to the storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\TrustedDevices;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $devices = new TrustedDevices(new InMemoryOpaqueTokenStorage());
 * $cookie = $devices->trust($ana)->value;
 *
 * assert($devices->isTrusted($cookie, 'u-42'));
 * assert(!$devices->isTrusted($cookie, 'u-7'));   // bound to one subject
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §5.1 (session bindings) and §2
 * (authenticator assurance levels).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/session/
 *
 * @api
 */
final readonly class TrustedDevices
{
    public const string PREFIX = 'kdt_';

    public function __construct(
        private OpaqueTokenStorage $storage,
        private int $lifetimeSeconds = TokenPolicy::MAX_LIFETIME_SECONDS,
        private ?ClockInterface $clock = null,
    ) {
        if ($lifetimeSeconds < 60 || $lifetimeSeconds > TokenPolicy::MAX_LIFETIME_SECONDS) {
            throw InvalidPolicyException::outsideRange(policy: 'TrustedDevices', setting: 'lifetime (s)', minimum: 60, maximum: TokenPolicy::MAX_LIFETIME_SECONDS);
        }
    }

    public function trust(Identity $identity): AuthToken
    {
        $value = self::PREFIX . bin2hex(random_bytes(32));
        $expiresAt = new \DateTimeImmutable('@' . (($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp() + $this->lifetimeSeconds));
        $this->storage->store(tokenHash: hash('sha256', $value), identity: $identity, expiresAt: $expiresAt);

        return new AuthToken(value: $value, type: TokenType::Opaque, expiresAt: $expiresAt);
    }

    public function isTrusted(#[\SensitiveParameter] string $deviceToken, string $subject): bool
    {
        return str_starts_with($deviceToken, self::PREFIX) && $this->storage->find(hash('sha256', $deviceToken))?->subject === $subject;
    }

    public function forget(#[\SensitiveParameter] string $deviceToken): void
    {
        $this->storage->delete(hash('sha256', $deviceToken));
    }

    /** Forgets every trusted device of the subject, as a password change should. */
    public function forgetAll(string $subject): void
    {
        $this->storage->deleteAll($subject);
    }
}
