<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

/**
 * What a user typed or presented to log in: a principal, a secret and the
 * provider that knows how to check them.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): built once from the request
 * and read by one provider; the secret never leaves it in a dump.
 *
 * Spec v4.3.3: Value Object (`final readonly`). It accepts any strings,
 * since they come from the user: {@see isWellFormed()} lets the login layer
 * refuse an empty or oversized value as a failed login, before hashing.
 *
 * Preconditions: none; isWellFormed() bounds the principal at 254 bytes
 * (RFC 5321 §4.5.3.1) and the secret at 4096 bytes, which keeps a hashing
 * request cheap.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\ValueObject\Credentials;
 *
 * $credentials = new Credentials(principal: 'ana@example.com', secret: 'a long passphrase');
 *
 * assert($credentials->isWellFormed() && $credentials->provider === 'password');
 * assert(!str_contains(print_r($credentials, true), 'passphrase'));   // dumps redact the secret
 * ```
 *
 * References: ADR-005 (secret redaction), ADR-012; OWASP Authentication
 * Cheat Sheet (password length).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class Credentials
{
    public const int MAX_PRINCIPAL_BYTES = 254;
    public const int MAX_SECRET_BYTES = 4096;

    /**
     * @param string                $principal A username, an e-mail address or a token subject
     * @param string                $secret    The password or token
     * @param string                $provider  The key of the provider that checks them
     * @param array<string, string> $metadata  Extra request facts a provider may read
     */
    public function __construct(
        public string $principal,
        #[\SensitiveParameter]
        public string $secret,
        public string $provider = 'password',
        public array $metadata = [],
    ) {}

    /** Whether the principal and the secret are non-empty and within their byte limits. */
    public function isWellFormed(): bool
    {
        return self::within($this->principal, self::MAX_PRINCIPAL_BYTES)
            && self::within($this->secret, self::MAX_SECRET_BYTES);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'principal' => $this->principal,
            'provider' => $this->provider,
            'metadata' => $this->metadata,
            'secret' => '[REDACTED]',
        ];
    }

    private static function within(#[\SensitiveParameter] string $value, int $maximum): bool
    {
        return $value !== '' && strlen($value) <= $maximum;
    }
}
