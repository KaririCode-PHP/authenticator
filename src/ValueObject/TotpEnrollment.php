<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

/**
 * A TOTP enrolment that has begun and awaits a first code: the secret, the
 * otpauth URI for the QR code and the recovery codes.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): created by the enroller's
 * begin(); the application keeps it on the server until confirm().
 *
 * Spec v4.3.3: Value Object (`final readonly`). Nothing is stored before
 * the confirmation; the secret and the codes never appear in a dump.
 *
 * Preconditions: kept server-side (a session), never round-tripped through
 * the client.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $pending = $enroller->begin('ana@example.com', 'Acme');
 *     $session->set('mfa.pending', $pending);
 *     $view->qr($pending->provisioningUri);
 *
 * References: ADR-005, ADR-012; RFC 6238.
 *
 * @see https://github.com/google/google-authenticator/wiki/Key-Uri-Format
 *
 * @api
 */
final readonly class TotpEnrollment
{
    public function __construct(
        #[\SensitiveParameter]
        public string $secret,
        #[\SensitiveParameter]
        public string $provisioningUri,
        public BackupCodeSet $backupCodes,
    ) {}

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['secret' => '[REDACTED]', 'provisioningUri' => '[REDACTED]', 'backupCodes' => '[REDACTED]'];
    }
}
