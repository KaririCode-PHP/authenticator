<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Extractor;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Finds the credential in a PSR-7 request.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the HTTP adapter of the extraction
 * stage; returns null for anything that is not a ServerRequestInterface.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Order of precedence:
 *   1. Authorization: Bearer / Basic — scheme matched case-insensitively
 *      (RFC 9110 §11.1)
 *   2. API key header (default X-API-Key)
 *   3. API key query parameter — only when a parameter name is given;
 *      disabled by default because URLs end up in access logs, browser
 *      history and Referer headers (RFC 6750 §2.3, §5.3; CWE-598)
 *   4. `client_certificate` request attribute set by kariricode/http's
 *      ClientCertificateMiddleware (read by duck typing: subjectDn,
 *      fingerprint, issuerDn, serialNumber)
 *
 * Preconditions: query-string keys are read only when apiKeyQueryParam is
 * set; the certificate attribute must come from trusted middleware.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $extractor = new HttpCredentialExtractor(apiKeyHeader: 'X-Service-Key');
 * $request = new ServerRequest('GET', '/stock', ['X-Service-Key' => 'sk_test_orders_1']);
 *
 * $credential = $extractor->extract($request);
 *
 * assert($credential instanceof ApiKeyCredential && $credential->key === 'sk_test_orders_1');
 * ```
 *
 * References: ADR-002; RFC 6750 §2; RFC 9110 §11.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6750#section-2
 *
 * @api
 */
final readonly class HttpCredentialExtractor implements CredentialExtractor
{
    public const string CLIENT_CERT_ATTRIBUTE = 'client_certificate';

    /**
     * @param string|null $apiKeyQueryParam Query parameter to read API keys
     *                                      from; null keeps it disabled
     */
    public function __construct(
        private string $apiKeyHeader = 'X-API-Key',
        private ?string $apiKeyQueryParam = null,
        private string $clientCertAttribute = self::CLIENT_CERT_ATTRIBUTE,
    ) {}

    #[\Override]
    public function extract(mixed $source): ?Credential
    {
        if (!$source instanceof ServerRequestInterface) {
            return null;
        }

        return self::fromAuthorization($source->getHeaderLine('Authorization'))
            ?? $this->apiKey($source)
            ?? self::clientCertificate($source->getAttribute($this->clientCertAttribute));
    }

    private static function fromAuthorization(string $authorization): ?Credential
    {
        $bearer = AuthenticationScheme::Bearer->credentialsFrom($authorization);
        if ($bearer !== null) {
            return new BearerToken($bearer);
        }

        $basic = AuthenticationScheme::Basic->credentialsFrom($authorization);

        return $basic !== null ? BasicCredential::fromBase64($basic) : null;
    }

    private function apiKey(ServerRequestInterface $request): ?ApiKeyCredential
    {
        $header = $request->getHeaderLine($this->apiKeyHeader);
        if ($header !== '') {
            return new ApiKeyCredential($header, 'header');
        }

        if ($this->apiKeyQueryParam === null) {
            return null;
        }

        $query = $request->getQueryParams();

        return isset($query[$this->apiKeyQueryParam]) && is_string($query[$this->apiKeyQueryParam]) && $query[$this->apiKeyQueryParam] !== ''
            ? new ApiKeyCredential($query[$this->apiKeyQueryParam], 'query')
            : null;
    }

    private static function clientCertificate(mixed $certificate): ?ClientCertCredential
    {
        $subjectDn = self::stringProperty($certificate, 'subjectDn');
        if ($subjectDn === '') {
            return null;
        }

        return new ClientCertCredential(
            subjectDn: $subjectDn,
            fingerprint: self::stringProperty($certificate, 'fingerprint'),
            issuerDn: self::stringProperty($certificate, 'issuerDn'),
            serialNumber: self::stringProperty($certificate, 'serialNumber'),
        );
    }

    /** Public string property of a duck-typed object; '' when absent or not a string. */
    private static function stringProperty(mixed $object, string $name): string
    {
        $properties = is_object($object) ? get_object_vars($object) : [];

        return isset($properties[$name]) && is_string($properties[$name]) ? $properties[$name] : '';
    }
}
