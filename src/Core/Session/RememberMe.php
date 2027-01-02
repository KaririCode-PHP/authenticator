<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Session;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\UserProvider;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Token\ClaimReader;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\RememberedLogin;
use KaririCode\Authenticator\ValueObject\RememberMePolicy;
use Psr\Clock\ClockInterface;

/**
 * Long-lived "remember me" tokens, replaced on every use, with theft
 * detection.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the token storage, the revocation list
 * and the clock are injected.
 *
 * Spec v4.3.3: final service. A token is a family identifier and 256 random
 * bits, stored by SHA-256. restore() hands out the next token of the family
 * and gives the presented one a grace period ({@see RememberMePolicy}) for
 * requests already in flight; the first use alone sets that end, so replays
 * cannot keep a token alive. A replaced token that comes back after its
 * grace period means two parties hold the family, so the family is revoked
 * and both lose it: the goal of the split-token pattern, reached with hashed
 * lookups. The next token is stored before the presented one is looked at for
 * the last time, so a forgetAll() that runs meanwhile leaves neither (ADR-012,
 * amendment). A restored login is at AuthenticationLevel::Remembered: NIST SP
 * 800-63B-4 §5.1 does not let a "remember my browser" feature stand in for
 * authentication, so whatever needs an authenticated subject asks for the
 * password again.
 *
 * Every token carries on the identity of the login, and a family that is used
 * never ends: a role taken from the account stays in it. Pass the UserProvider
 * to restore(), and the identity is read from the account every time, as
 * JwtTokens does.
 *
 * Preconditions: the token travels in a Secure, HttpOnly cookie; the
 * storage holds remember-me tokens only, since forgetAll() removes every
 * token of the subject in it.
 *
 * Thread-safety: immutable; the storage and the list carry the concurrency.
 *
 * Side effects: writes to the storage and the revocation list.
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
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $rememberMe = new RememberMe(
 *     new InMemoryOpaqueTokenStorage(),
 *     new RevocationStore(new InMemoryCounterStore()),
 * );
 * $cookie = $rememberMe->issue($ana);
 *
 * $restored = $rememberMe->restore($cookie->value);
 *
 * assert($restored?->identity->subject === 'u-42');
 * assert($restored->token->value !== $cookie->value);   // set the new cookie
 * ```
 *
 * References: ADR-012; RFC 9700 §4.14.2 (refresh token rotation and reuse
 * detection); NIST SP 800-63B-4 §5.1 (session bindings); OWASP Session
 * Management Cheat Sheet.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * @api
 */
final readonly class RememberMe
{
    public const string PREFIX = 'krm_';

    public function __construct(
        private OpaqueTokenStorage $storage,
        private RevocationStore $revocations,
        private RememberMePolicy $policy = new RememberMePolicy(),
        private ?ClockInterface $clock = null,
    ) {}

    public function issue(Identity $identity): AuthToken
    {
        return $this->token(bin2hex(random_bytes(16)), $identity);
    }

    /**
     * The remembered identity and the token that replaces the presented one; null when unknown, expired or stolen.
     *
     * With $users the roles and claims are those of the account now, and null also answers for an account that is
     * gone; without, they are those of the login.
     */
    public function restore(#[\SensitiveParameter] string $token, ?UserProvider $users = null): ?RememberedLogin
    {
        $family = self::family($token);
        if ($family === null || $this->revocations->isFamilyRevoked($family)) {
            return null;
        }

        $hash = hash('sha256', $token);
        $remembered = $this->storage->find($hash);
        if ($remembered === null) {
            if ($this->revocations->isTokenRevoked($hash)) {
                $this->revocations->revokeFamily($family);
            }

            return null;
        }

        $identity = $users === null ? $remembered : self::current($remembered, $users);

        return $identity === null ? null : $this->replace(hash: $hash, family: $family, identity: $identity);
    }

    /** Forgets the token and its family: a logout on this device. */
    public function forget(#[\SensitiveParameter] string $token): void
    {
        $this->storage->delete(hash('sha256', $token));
        $family = self::family($token);
        if ($family !== null) {
            $this->revocations->revokeFamily($family);
        }
    }

    /** Forgets every remembered login of the subject. */
    public function forgetAll(string $subject): void
    {
        $this->storage->deleteAll($subject);
    }

    /** The account as it is now, with the instant of the remembered login; the epoch, never a recent one, when it has none. */
    private static function current(Identity $remembered, UserProvider $users): ?Identity
    {
        $loggedInAt = new \DateTimeImmutable('@' . ClaimReader::integer($remembered->claims, 'auth_time'));

        return $users->findBySubject($remembered->subject)?->identity($remembered->scheme, $loggedInAt);
    }

    private function replace(string $hash, string $family, Identity $identity): ?RememberedLogin
    {
        $next = $this->token($family, $identity);
        if ($this->storage->find($hash) === null) {
            // Forgotten by another request in between.
            $this->storage->delete(hash('sha256', $next->value));

            return null;
        }

        if ($this->revocations->claim($hash, $this->later($this->policy->lifetimeSeconds))) {
            $this->storage->extend($hash, $this->later($this->policy->graceSeconds));
        }

        return new RememberedLogin($identity, $next);
    }

    private function token(string $family, Identity $identity): AuthToken
    {
        $value = self::PREFIX . $family . '.' . bin2hex(random_bytes(32));
        $expiresAt = $this->later($this->policy->lifetimeSeconds);
        $this->storage->store(tokenHash: hash('sha256', $value), identity: $identity, expiresAt: $expiresAt);

        return new AuthToken(value: $value, type: TokenType::Opaque, expiresAt: $expiresAt);
    }

    private static function family(#[\SensitiveParameter] string $token): ?string
    {
        return preg_match('/\A' . self::PREFIX . '([0-9a-f]{32})\.[0-9a-f]{64}\z/', $token, $match) === 1 ? $match[1] : null;
    }

    private function later(int $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp() + $seconds));
    }
}
