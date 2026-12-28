<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Credential;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * HTTP Basic user-id and password as decoded from the Authorization header.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): immutable carrier of
 * untrusted material.
 *
 * Spec v4.3.3: Value Object (`final readonly`) with a named constructor.
 * The password stays in plaintext only until the verifier checks it and
 * is marked #[\SensitiveParameter], so it never appears in stack traces,
 * and var_dump() and print_r() show it redacted.
 *
 * Preconditions: fromBase64() guarantees a user-id without colons and no
 * control characters in either part.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BasicCredential;
 *
 * $credential = BasicCredential::fromBase64(base64_encode('ana:s3cret'));
 *
 * assert($credential?->username === 'ana' && $credential->password === 's3cret');
 * assert(BasicCredential::fromBase64('%%%') === null);
 * ```
 *
 * References: RFC 7617 §2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7617#section-2
 *
 * @api
 */
final readonly class BasicCredential implements Credential
{
    public function __construct(
        public string $username,
        #[\SensitiveParameter]
        public string $password,
    ) {}

    #[\Override]
    public function scheme(): AuthenticationScheme
    {
        return AuthenticationScheme::Basic;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['username' => $this->username, 'password' => '[REDACTED]'];
    }

    /**
     * Decodes the token68 that follows "Basic ".
     *
     * The user-id ends at the first colon — the password may contain
     * colons, the user-id may not — and neither part may contain control
     * characters (RFC 7617 §2).
     *
     * @return self|null Null when the value is not strict base64, has no
     *                   colon, or contains control characters
     */
    public static function fromBase64(#[\SensitiveParameter] string $encoded): ?self
    {
        $decoded = base64_decode($encoded, true);
        if ($decoded === false || preg_match('/[\x00-\x1F\x7F]/', $decoded) === 1) {
            return null;
        }

        $colon = strpos($decoded, ':');
        if ($colon === false) {
            return null;
        }

        return new self(
            username: substr($decoded, 0, $colon),
            password: substr($decoded, $colon + 1),
        );
    }
}
