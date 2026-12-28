<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * Raw credential material located by an extractor, not yet trusted.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): credentials are protocol-free;
 * HTTP headers, gRPC metadata and handshake headers all produce the
 * same value objects.
 *
 * Spec v4.3.3: Contract. Implementations are immutable value objects
 * that mark secret parameters with #[\SensitiveParameter]; validation
 * belongs to {@see TokenValidator}.
 *
 * Preconditions: implementations carry untrusted material; nothing may be
 * assumed before validation.
 *
 * Thread-safety: implementations are immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $request = new ServerRequest('GET', '/', ['Authorization' => 'Bearer 7f9c2ba4e88f']);
 * $credential = (new HttpCredentialExtractor())->extract($request);
 *
 * assert($credential?->scheme() === AuthenticationScheme::Bearer);
 * ```
 *
 * References: ADR-002; RFC 9110 §11.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11
 *
 * @api
 */
interface Credential
{
    public function scheme(): AuthenticationScheme;
}
