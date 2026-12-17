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
 *     $backup->verify('u-42', '3f2a-91c0-77de-0b14'); // true once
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
