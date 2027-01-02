<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Session;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Token\ClaimReader;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\SessionPolicy;
use Psr\Clock\ClockInterface;

/**
 * Server-side sessions: a random token in a cookie, the identity on the
 * server, an idle and an absolute timeout.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): no cookie or HTTP type; the
 * application carries the token in whatever its transport offers.
 *
 * Spec v4.3.3: final service over {@see OpaqueTokenStorage}, with no state
 * of its own, so it serves long-running runtimes as well as PHP-FPM. Tokens
 * carry 256 random bits and are stored by SHA-256. The stored identity gets
 * a `session_start` claim; resume() slides the idle timeout and ends the
 * session at the absolute one, counted from that claim; regenerate() moves
 * the session to a new token, which a change of privilege must do (CWE-384).
 * The new token is stored before the old one is taken, so an endAll() that
 * runs meanwhile leaves neither (ADR-012, amendment). Only authentication
 * state lives here: application data belongs in the application's own session.
 *
 * Preconditions: the token travels in a Secure, HttpOnly, SameSite cookie,
 * ideally named with the __Host- prefix and Path=/; the storage holds
 * sessions only, since endAll() removes every token of the subject in it.
 *
 * Thread-safety: immutable; the storage carries the concurrency.
 *
 * Side effects: writes to the storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\Sessions;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $sessions = new Sessions(new InMemoryOpaqueTokenStorage());
 * $cookie = $sessions->start($ana)->value;
 *
 * assert($sessions->resume($cookie)?->subject === 'u-42');
 *
 * $sessions->end($cookie);
 * assert($sessions->resume($cookie) === null);
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §5.1 (session secrets of at least
 * 64 random bits; cookie attributes) and §2 (reauthentication at AAL2: 24
 * hours overall, 1 hour inactive); OWASP Session Management Cheat Sheet;
 * CWE-384.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
 *
 * @api
 */
final readonly class Sessions
{
    public const string PREFIX = 'kss_';

    public const string STARTED_CLAIM = 'session_start';

    public function __construct(
        private OpaqueTokenStorage $storage,
        private SessionPolicy $policy = new SessionPolicy(),
        private ?ClockInterface $clock = null,
    ) {}

    public function start(Identity $identity): AuthToken
    {
        return $this->open(new Identity(
            subject: $identity->subject,
            scheme: $identity->scheme,
            roles: $identity->roles,
            scopes: $identity->scopes,
            claims: [...$identity->claims, self::STARTED_CLAIM => $this->now()],
        ));
    }

    /** The identity of a live session, its idle timeout renewed; null once the session ended or expired. */
    public function resume(#[\SensitiveParameter] string $token): ?Identity
    {
        $hash = hash('sha256', $token);
        $identity = str_starts_with($token, self::PREFIX) ? $this->storage->find($hash) : null;
        if ($identity === null) {
            return null;
        }

        if ($this->deadline($identity) <= $this->now()) {
            $this->storage->delete($hash);

            return null;
        }

        $this->storage->extend($hash, $this->expiry($identity));

        return $identity;
    }

    /** Moves the session to a new token and ends the old one; null when the session is gone. */
    public function regenerate(#[\SensitiveParameter] string $token): ?AuthToken
    {
        $hash = hash('sha256', $token);
        $session = str_starts_with($token, self::PREFIX) ? $this->storage->find($hash) : null;
        if ($session === null) {
            return null;
        }

        $next = $this->open($session);
        if ($this->storage->consume($hash) !== null) {
            return $next;
        }

        // Ended or moved by another request in between.
        $this->end($next->value);

        return null;
    }

    public function end(#[\SensitiveParameter] string $token): void
    {
        $this->storage->delete(hash('sha256', $token));
    }

    /** Ends every session of the subject. */
    public function endAll(string $subject): void
    {
        $this->storage->deleteAll($subject);
    }

    private function open(Identity $session): AuthToken
    {
        $value = self::PREFIX . bin2hex(random_bytes(32));
        $expiresAt = $this->expiry($session);
        $this->storage->store(tokenHash: hash('sha256', $value), identity: $session, expiresAt: $expiresAt);

        return new AuthToken(value: $value, type: TokenType::Opaque, expiresAt: $expiresAt);
    }

    /** The idle expiry, never past the absolute deadline. */
    private function expiry(Identity $session): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . min($this->deadline($session), $this->now() + $this->policy->idleSeconds));
    }

    private function deadline(Identity $session): int
    {
        return ClaimReader::integer($session->claims, self::STARTED_CLAIM) + $this->policy->absoluteSeconds;
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }
}
