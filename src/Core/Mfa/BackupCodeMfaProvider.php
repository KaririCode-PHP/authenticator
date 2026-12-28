<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\BackupCodeStore;
use KaririCode\Authenticator\Contract\MfaProvider;
use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\ValueObject\HashedPassword;

/**
 * The recovery factor: one of the single-use codes generated at enrolment.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the code store and the hasher are
 * injected; codes are stored as password hashes, never in clear.
 *
 * Spec v4.3.3: final provider. A code is 16 hex digits (64 bits, OWASP's
 * minimum for recovery codes); spaces, dashes and case are ignored. A
 * matching hash is consumed atomically, so a code passes once. A subject
 * with no codes left is not enrolled.
 *
 * Preconditions: the subject comes from a server-issued challenge.
 *
 * Thread-safety: immutable; the store carries the concurrency.
 *
 * Side effects: verify() consumes the matching code.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\BackupCodeStore;
 * use KaririCode\Authenticator\Core\Mfa\BackupCodeMfaProvider;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\ValueObject\BackupCodeSet;
 *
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
 *
 * $hasher = new Argon2idHasher();
 * $set = BackupCodeSet::generate($hasher, count: 2);
 * $codes->replace('u-42', $set->hashes);
 * $provider = new BackupCodeMfaProvider($codes, $hasher);
 *
 * assert($provider->verify('u-42', $set->revealPlain()[0]));
 * assert(count($codes->hashes('u-42')) === 1);
 * ```
 *
 * References: ADR-012; OWASP Multifactor Authentication Cheat Sheet
 * (recovery codes); CWE-362.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class BackupCodeMfaProvider implements MfaProvider
{
    public function __construct(
        private BackupCodeStore $codes,
        private PasswordHasher $hasher,
    ) {}

    #[\Override]
    public function method(): MfaMethod
    {
        return MfaMethod::BackupCode;
    }

    #[\Override]
    public function isEnrolled(string $subject): bool
    {
        return $this->codes->hashes($subject) !== [];
    }

    #[\Override]
    public function challenge(string $subject): void {}

    #[\Override]
    public function verify(string $subject, #[\SensitiveParameter] string $code): bool
    {
        $candidate = strtolower(str_replace([' ', '-'], '', $code));
        if (preg_match('/\A[0-9a-f]{16}\z/', $candidate) !== 1) {
            return false;
        }

        foreach ($this->codes->hashes($subject) as $hash) {
            if ($this->hasher->verify($candidate, new HashedPassword($hash))) {
                return $this->codes->consume($subject, $hash);
            }
        }

        return false;
    }
}
