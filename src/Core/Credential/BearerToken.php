<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Credential;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * A bearer token (JWT or opaque) exactly as the client sent it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): immutable carrier of
 * untrusted material; nothing is parsed or verified here.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The token is marked
 * #[\SensitiveParameter], so it is redacted from stack traces, and
 * var_dump() and print_r() show it redacted.
 *
 * Preconditions: the token is opaque or a JWS compact serialization; nothing
 * is verified here.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 *
 * $jwt = new BearerToken('eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1LTQyIn0.c2ln');
 * $opaque = new BearerToken('kat_9b1d4e');
 *
 * assert($jwt->isJwtFormat());
 * assert(!$opaque->isJwtFormat());
 * ```
 *
 * References: RFC 6750 §2.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6750
 *
 * @api
 */
final readonly class BearerToken implements Credential
{
    public function __construct(
        #[\SensitiveParameter]
        public string $token,
    ) {}

    #[\Override]
    public function scheme(): AuthenticationScheme
    {
        return AuthenticationScheme::Bearer;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['token' => '[REDACTED]'];
    }

    /** Three dot-separated segments — the JWS compact serialization shape. */
    public function isJwtFormat(): bool
    {
        return substr_count($this->token, '.') === 2;
    }
}
