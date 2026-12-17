<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\BackupCodeStore;
use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\Contract\TotpSecretStore;
use KaririCode\Authenticator\ValueObject\BackupCodeSet;
use KaririCode\Authenticator\ValueObject\TotpEnrollment;

/**
 * Enrols, re-keys and removes a subject's authenticator app and its
 * recovery codes.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the stores, the hasher and the
 * verifier are injected.
 *
 * Spec v4.3.3: final service, in two steps. begin() creates a 160-bit
 * secret, its otpauth URI and ten recovery codes and stores nothing;
 * confirm() checks a first code from the app against the pending secret and
 * only then saves the secret and the code hashes. The confirming code is
 * claimed like a login code, so it cannot be replayed at login.
 *
 * Preconditions: the pending enrolment stays on the server between the two
 * steps; the subject is the logged-in one.
 *
 * Thread-safety: immutable.
 *
 * Side effects: confirm(), disable() and regenerateBackupCodes() write to
 * the stores.
 *
 * Example:
 *
 *     $pending = $enroller->begin('ana@example.com', 'Acme');
 *     // … the user scans the QR code and types a code …
 *     $enroller->confirm('u-42', $pending, $code); // true: saved
 *
 * References: ADR-012; RFC 4226 §4 (R6); RFC 6238.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238
 *
 * @api
 */
final readonly class TotpEnroller
{
    private const int SECRET_BYTES = 20;

    public function __construct(
        private TotpSecretStore $secrets,
        private BackupCodeStore $codes,
        private PasswordHasher $hasher,
        private TotpVerifier $verifier,
    ) {}

    public function begin(string $account, string $issuer): TotpEnrollment
    {
        $secret = Base32::encode(random_bytes(self::SECRET_BYTES));

        return new TotpEnrollment(secret: $secret, provisioningUri: Totp::provisioningUri(base32Secret: $secret, account: $account, issuer: $issuer), backupCodes: BackupCodeSet::generate($this->hasher));
    }

    /** Saves the enrolment when $code is the app's current code for the pending secret. */
    public function confirm(string $subject, TotpEnrollment $pending, #[\SensitiveParameter] string $code): bool
    {
        if (!$this->verifier->verify(subject: $subject, base32Secret: $pending->secret, code: $code)) {
            return false;
        }

        $this->secrets->save($subject, $pending->secret);
        $this->codes->replace($subject, $pending->backupCodes->hashes);

        return true;
    }

    /** Replaces the recovery codes; the old ones stop working. */
    public function regenerateBackupCodes(string $subject): BackupCodeSet
    {
        $codes = BackupCodeSet::generate($this->hasher);
        $this->codes->replace($subject, $codes->hashes);

        return $codes;
    }

    /** Removes the app and the recovery codes. */
    public function disable(string $subject): void
    {
        $this->secrets->delete($subject);
        $this->codes->replace($subject, []);
    }
}
