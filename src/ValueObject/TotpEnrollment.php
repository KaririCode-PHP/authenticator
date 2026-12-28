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
 * ```php
 * use KaririCode\Authenticator\Contract\BackupCodeStore;
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Mfa\TotpEnroller;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $store = new class implements TotpSecretStore, BackupCodeStore {
 *     public function find(string $subject): ?string { return null; }
 *     public function save(string $subject, string $secret): void {}
 *     public function delete(string $subject): void {}
 *     public function hashes(string $subject): array { return []; }
 *     public function consume(string $subject, string $hash): bool { return false; }
 *     public function replace(string $subject, array $hashes): void {}
 * };
 * $enroller = new TotpEnroller($store, $store, new BcryptHasher(),
 *     new TotpVerifier(new InMemoryCounterStore()));
 *
 * $pending = $enroller->begin('ana@example.com', 'Acme');   // keep it in the session
 *
 * assert(str_starts_with($pending->provisioningUri, 'otpauth://totp/Acme:'));   // the QR code
 * assert(count($pending->backupCodes->revealPlain()) === 10);
 * ```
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
