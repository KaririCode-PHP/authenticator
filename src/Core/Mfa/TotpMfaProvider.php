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
 * Spec v4.3.3: final provider. A subject is enrolled when its stored secret
 * decodes to at least 128 bits; a corrupt secret counts as not enrolled.
 * Nothing is sent on challenge: the app computes the code.
 *
 * Preconditions: the subject comes from a server-issued challenge.
 *
 * Thread-safety: immutable.
 *
 * Side effects: verify() records the used step through the verifier.
 *
 * Example:
 *
 *     $totp = new TotpMfaProvider($secrets, new TotpVerifier($counters));
 *     $totp->verify('u-42', $code);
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
        return TotpVerifier::isUsableSecret($this->secrets->find($subject) ?? '');
    }

    #[\Override]
    public function challenge(string $subject): void {}

    #[\Override]
    public function verify(string $subject, #[\SensitiveParameter] string $code): bool
    {
        return $this->verifier->verify(subject: $subject, base32Secret: $this->secrets->find($subject) ?? '', code: $code);
    }
}
