<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Locates credential material in a protocol-specific request.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): one extractor per protocol; each
 * returns null for sources it does not understand, so extractors chain.
 *
 * Spec v4.3.3: Contract. Extractors parse, they never validate. They must
 * only read locations the client cannot forge unless the deployment
 * vouches for them (see ADR-002 on trusted metadata).
 *
 * Preconditions: never validate; return null for sources or credentials the
 * extractor does not understand.
 *
 * Thread-safety: implementations are stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\Credential;
 * use KaririCode\Authenticator\Contract\CredentialExtractor;
 * use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
 * use KaririCode\Authenticator\Core\Extractor\ChainExtractor;
 * use KaririCode\Authenticator\Core\Extractor\HandshakeCredentialExtractor;
 *
 * $cookie = new class () implements CredentialExtractor {
 *     public function extract(mixed $source): ?Credential
 *     {
 *         return isset($source['api_key']) ? new ApiKeyCredential($source['api_key']) : null;
 *     }
 * };
 * $extractor = new ChainExtractor(new HandshakeCredentialExtractor(), $cookie);
 *
 * $credential = $extractor->extract(['api_key' => 'sk_test_orders_1']);
 *
 * assert($credential instanceof ApiKeyCredential);
 * ```
 *
 * References: ADR-002; RFC 9110 §11.6.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11.6.2
 *
 * @api
 */
interface CredentialExtractor
{
    /**
     * @return Credential|null Null when the source carries no credential
     *                         this extractor understands
     */
    public function extract(mixed $source): ?Credential;
}
