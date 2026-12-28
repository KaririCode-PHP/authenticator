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
 * ```php
 * use KaririCode\Authenticator\Contract\BackupCodeStore;
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\Totp;
 * use KaririCode\Authenticator\Core\Mfa\TotpEnroller;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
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
 * $codes = new class () implements BackupCodeStore {
 *     private array $hashes = [];
 *
 *     public function hashes(string $subject): array
 *     {
 *         return $this->hashes[$subject] ?? [];
 *     }
 *
 *     public function consume(string $subject, string $hash): bool
 *     {
 *         $left = array_values(array_diff($this->hashes($subject), [$hash]));
 *         $used = count($left) < count($this->hashes($subject));
 *         $this->hashes[$subject] = $left;
 *
 *         return $used;
 *     }
 *
 *     public function replace(string $subject, array $hashes): void
 *     {
 *         $this->hashes[$subject] = $hashes;
 *     }
 * };
 * $clock = new class () implements ClockInterface {
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('2026-12-01 12:00:00 UTC');
 *     }
 * };
 * $verifier = new TotpVerifier(new InMemoryCounterStore(), $clock);
 * $enroller = new TotpEnroller($secrets, $codes, new Argon2idHasher(), $verifier);
 *
 * $pending = $enroller->begin('ana@example.com', 'Acme');   // show the URI as a QR code
 * $typed = Totp::at((string) Base32::decode($pending->secret), $clock->now()->getTimestamp());
 *
 * assert($enroller->confirm('u-42', $pending, $typed));
 * assert($secrets->find('u-42') === $pending->secret);
 * ```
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
