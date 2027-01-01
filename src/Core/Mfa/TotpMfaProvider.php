<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\MfaProvider;
use KaririCode\Authenticator\Contract\TotpSecretStore;
use KaririCode\Authenticator\Enum\MfaMethod;

/**
 * The second factor of an authenticator app: a TOTP code from the secret
 * the subject enrolled.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the secret store and the verifier are
 * injected.
 *
 * Spec v4.3.3: final provider. A subject is enrolled when the store holds a
 * secret for it. One that is corrupt, or decodes to less than 128 bits,
 * accepts no code: the second factor stays due, and the login cannot finish
 * with the password alone. Nothing is sent on challenge: the app computes
 * the code.
 *
 * Preconditions: the subject comes from a server-issued challenge.
 *
 * Thread-safety: immutable.
 *
 * Side effects: verify() records the used step through the verifier.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\Totp;
 * use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use Psr\Clock\ClockInterface;
 *
 * $secrets = new class () implements TotpSecretStore {
 *     private array $secrets = [];
 *
 *     public function find(string $subject): ?string
 *     {
 *         return $this->secrets[$subject] ?? null;
 *     }
 *
 *     public function save(string $subject, string $secret): void
 *     {
 *         $this->secrets[$subject] = $secret;
 *     }
 *
 *     public function delete(string $subject): void
 *     {
 *         unset($this->secrets[$subject]);
 *     }
 * };
 * $clock = new class () implements ClockInterface {
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('2026-12-01 12:00:00 UTC');
 *     }
 * };
 * $key = random_bytes(20);
 * $secrets->save('u-42', Base32::encode($key));
 * $totp = new TotpMfaProvider($secrets, new TotpVerifier(new InMemoryCounterStore(), $clock));
 *
 * assert($totp->verify('u-42', Totp::at($key, $clock->now()->getTimestamp())));
 * ```
 *
 * References: ADR-012; RFC 6238.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238
 *
 * @api
 */
final readonly class TotpMfaProvider implements MfaProvider
{
    public function __construct(
        private TotpSecretStore $secrets,
        private TotpVerifier $verifier,
    ) {}

    #[\Override]
    public function method(): MfaMethod
    {
        return MfaMethod::Totp;
    }

    #[\Override]
    public function isEnrolled(string $subject): bool
    {
        return $this->secrets->find($subject) !== null;
    }

    #[\Override]
    public function challenge(string $subject): void {}

    #[\Override]
    public function verify(string $subject, #[\SensitiveParameter] string $code): bool
    {
        return $this->verifier->verify(subject: $subject, base32Secret: $this->secrets->find($subject) ?? '', code: $code);
    }
}
