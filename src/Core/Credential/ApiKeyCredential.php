<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Credential;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * An API key exactly as the client sent it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): immutable carrier of
 * untrusted material.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The key is marked
 * #[\SensitiveParameter] and redacted from dumps; `source` records where it was found
 * ("header" or "query") so query-string keys can be audited — they leak
 * into logs and Referer headers (CWE-598).
 *
 * Preconditions: the key is untrusted until ApiKeyValidator checks it;
 * source is "header" or "query".
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $key = new ApiKeyCredential('sk_live_...', source: 'header');
 *
 * References: ADR-002; CWE-598.
 *
 * @see https://cwe.mitre.org/data/definitions/598.html
 *
 * @api
 */
final readonly class ApiKeyCredential implements Credential
{
    public function __construct(
        #[\SensitiveParameter]
        public string $key,
        public string $source = 'header',
    ) {}

    #[\Override]
    public function scheme(): AuthenticationScheme
    {
        return AuthenticationScheme::ApiKey;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['source' => $this->source, 'key' => '[REDACTED]'];
    }
}
