<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * A fresh set of recovery codes: the plain codes to show once and the
 * hashes to store.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): generated whole; the plain
 * codes never appear in a dump or a string cast.
 *
 * Spec v4.3.3: Value Object (`final readonly`). Each code holds 64 random
 * bits as 16 hex digits, shown in four groups; its hash comes from the
 * login layer's PasswordHasher.
 *
 * Preconditions: 1 to 20 codes.
 *
 * Thread-safety: immutable.
 *
 * Side effects: generate() reads the CSPRNG and hashes every code.
 *
 * Example:
 *
 *     $set = BackupCodeSet::generate($hasher);
 *     $set->revealPlain(); // ['3f2a-91c0-77de-0b14', …] — show once
 *     $set->hashes;        // store these
 *
 * References: ADR-005 (redaction), ADR-012; OWASP Multifactor
 * Authentication Cheat Sheet (recovery codes).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class BackupCodeSet
{
    /**
     * @param list<string> $plain  Codes to show once
     * @param list<string> $hashes Their hashes, in the same order
     */
    private function __construct(
        private array $plain,
        public array $hashes,
    ) {}

    public static function generate(PasswordHasher $hasher, int $count = 10): self
    {
        if ($count < 1 || $count > 20) {
            throw ConfigurationException::invalidValue('BackupCodeSet', sprintf('the count must be between 1 and 20, %d given', $count));
        }

        $plain = [];
        $hashes = [];
        for ($index = 0; $index < $count; ++$index) {
            $code = bin2hex(random_bytes(8));
            $plain[] = implode('-', str_split($code, 4));
            $hashes[] = $hasher->hash($code)->hash;
        }

        return new self($plain, $hashes);
    }

    /** @return list<string> */
    public function revealPlain(): array
    {
        return $this->plain;
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['count' => count($this->plain), 'plain' => '[REDACTED]', 'hashes' => '[REDACTED]'];
    }
}
