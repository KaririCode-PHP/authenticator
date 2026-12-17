<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Extractor;

use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Core\Extractor\ChainExtractor;
use KaririCode\Authenticator\Core\Extractor\HandshakeCredentialExtractor;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Extractor\MetadataCredentialExtractor;
use PHPUnit\Framework\TestCase;

final class ExtractorTest extends TestCase
{
    // ── HttpCredentialExtractor ──────────────────────────────────────────

    public function testHttpExtractsBearerToken(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Bearer my-jwt-token']);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-jwt-token', $credential->token);
    }

    public function testHttpExtractsBasicAuth(): void
    {
        $encoded = base64_encode('admin:secret');
        $request = $this->mockRequest(headers: ['Authorization' => "Basic {$encoded}"]);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BasicCredential::class, $credential);
        self::assertSame('admin', $credential->username);
        self::assertSame('secret', $credential->password);
    }

    public function testHttpExtractsApiKeyFromHeader(): void
    {
        $request = $this->mockRequest(headers: ['X-API-Key' => 'sk_live_abc']);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('sk_live_abc', $credential->key);
        self::assertSame('header', $credential->source);
    }

    public function testHttpExtractsApiKeyFromQuery(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => 'query-key-123']);
        $extractor = new HttpCredentialExtractor(apiKeyQueryParam: 'api_key');

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('query-key-123', $credential->key);
        self::assertSame('query', $credential->source);
    }

    public function testHttpExtractsClientCertFromAttribute(): void
    {
        $cert = new \stdClass();
        $cert->subjectDn = 'CN=svc-a,O=Corp';
        $cert->fingerprint = 'aabb';
        $cert->issuerDn = 'CN=CA';
        $cert->serialNumber = 'FF01';

        $request = $this->mockRequest(attributes: ['client_certificate' => $cert]);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ClientCertCredential::class, $credential);
        self::assertSame('CN=svc-a,O=Corp', $credential->subjectDn);
        self::assertSame('aabb', $credential->fingerprint);
    }

    public function testHttpPriorityBearerOverApiKey(): void
    {
        $request = $this->mockRequest(headers: [
            'Authorization' => 'Bearer jwt-token',
            'X-API-Key' => 'api-key',
        ]);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
    }

    public function testHttpReturnsNullForNoCredentials(): void
    {
        $request = $this->mockRequest();
        $extractor = new HttpCredentialExtractor();

        self::assertNull($extractor->extract($request));
    }

    public function testHttpReturnsNullForNonPsrRequest(): void
    {
        $extractor = new HttpCredentialExtractor();

        self::assertNull($extractor->extract('not-a-request'));
    }

    public function testHttpEmptyBearerReturnsNull(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Bearer ']);
        $extractor = new HttpCredentialExtractor();

        // "Bearer " with trailing space but no token
        $credential = $extractor->extract($request);

        // Should fall through to next extraction method or return null
        self::assertTrue($credential === null || !($credential instanceof BearerToken));
    }

    // ── MetadataCredentialExtractor ──────────────────────────────────────

    public function testMetadataExtractsBearerToken(): void
    {
        $request = $this->mockGrpcRequest(['authorization' => 'Bearer grpc-jwt']);
        $extractor = new MetadataCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('grpc-jwt', $credential->token);
    }

    public function testMetadataExtractsValidatedCert(): void
    {
        $request = $this->mockGrpcRequest([
            'x-validated-client-cert' => 'CN=svc-a,O=Corp',
            'x-client-cert-hash' => 'aabb',
        ]);
        $extractor = new MetadataCredentialExtractor(trustCertificateMetadata: true);

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ClientCertCredential::class, $credential);
        self::assertSame('CN=svc-a,O=Corp', $credential->subjectDn);
    }

    public function testMetadataExtractsRawCertDn(): void
    {
        $request = $this->mockGrpcRequest(['x-client-cert-dn' => 'CN=proxy-svc']);
        $extractor = new MetadataCredentialExtractor(trustCertificateMetadata: true);

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ClientCertCredential::class, $credential);
        self::assertSame('CN=proxy-svc', $credential->subjectDn);
    }

    public function testMetadataPriorityBearerOverCert(): void
    {
        $request = $this->mockGrpcRequest([
            'authorization' => 'Bearer jwt',
            'x-validated-client-cert' => 'CN=svc',
        ]);
        $extractor = new MetadataCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
    }

    public function testMetadataReturnsNullForEmptyMetadata(): void
    {
        $request = $this->mockGrpcRequest([]);
        $extractor = new MetadataCredentialExtractor();

        self::assertNull($extractor->extract($request));
    }

    public function testMetadataReturnsNullForNonObject(): void
    {
        $extractor = new MetadataCredentialExtractor();

        self::assertNull($extractor->extract('string'));
    }

    // ── HandshakeCredentialExtractor ─────────────────────────────────────

    public function testHandshakeExtractsBearerFromAuthorization(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['authorization' => 'Bearer ws-jwt']);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('ws-jwt', $credential->token);
    }

    public function testHandshakeExtractsTokenFromSubprotocol(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract([
            'sec-websocket-protocol' => 'access_token.my-jwt-token, graphql-ws',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-jwt-token', $credential->token);
    }

    public function testHandshakeExtractsApiKey(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['x-api-key' => 'ws-key-123']);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('ws-key-123', $credential->key);
    }

    public function testHandshakePriorityBearerOverSubprotocol(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract([
            'authorization' => 'Bearer jwt-from-header',
            'sec-websocket-protocol' => 'access_token.jwt-from-proto',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('jwt-from-header', $credential->token);
    }

    public function testHandshakeReturnsNullForEmptyHeaders(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        self::assertNull($extractor->extract([]));
    }

    public function testHandshakeReturnsNullForNonArray(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        self::assertNull($extractor->extract(new \stdClass()));
    }

    public function testHandshakeCustomTokenPrefix(): void
    {
        $extractor = new HandshakeCredentialExtractor(tokenProtocolPrefix: 'token.');

        $credential = $extractor->extract([
            'sec-websocket-protocol' => 'token.my-custom-jwt',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-custom-jwt', $credential->token);
    }

    // ── ChainExtractor ───────────────────────────────────────────────────

    public function testChainTriesExtractorsInOrder(): void
    {
        $chain = new ChainExtractor(
            new HttpCredentialExtractor(),
            new MetadataCredentialExtractor(),
            new HandshakeCredentialExtractor(),
        );

        // HTTP request
        $request = $this->mockRequest(headers: ['Authorization' => 'Bearer http-jwt']);
        $credential = $chain->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('http-jwt', $credential->token);
    }

    public function testChainFallsToSecondExtractor(): void
    {
        $chain = new ChainExtractor(
            new HttpCredentialExtractor(), // won't match gRPC request
            new MetadataCredentialExtractor(),
        );

        $request = $this->mockGrpcRequest(['authorization' => 'Bearer grpc-jwt']);
        $credential = $chain->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('grpc-jwt', $credential->token);
    }

    public function testChainReturnsNullWhenNoMatch(): void
    {
        $chain = new ChainExtractor(
            new HttpCredentialExtractor(),
        );

        self::assertNull($chain->extract(42));
    }

    // ── Mock Helpers ─────────────────────────────────────────────────────

    /**
     * @param array<string, string>        $headers
     * @param array<string, string>        $queryParams
     * @param array<string, mixed>         $attributes
     */
    private function mockRequest(array $headers = [], array $queryParams = [], array $attributes = []): object
    {
        return new class ($headers, $queryParams, $attributes) implements \Psr\Http\Message\ServerRequestInterface {
            public function __construct(
                private readonly array $headers,
                private readonly array $queryParams,
                private readonly array $attributes,
            ) {}

            public function getHeaderLine(string $name): string
            {
                return $this->headers[$name] ?? '';
            }

            public function hasHeader(string $name): bool
            {
                return isset($this->headers[$name]);
            }

            public function getQueryParams(): array
            {
                return $this->queryParams;
            }

            public function getAttribute(string $name, $default = null): mixed
            {
                return $this->attributes[$name] ?? $default;
            }

            // Unused PSR-7 methods — minimal mock
            public function getProtocolVersion(): string
            {
                return '1.1';
            }
            public function withProtocolVersion(string $version): static
            {
                return $this;
            }
            public function getHeaders(): array
            {
                return [];
            }
            public function getHeader(string $name): array
            {
                return [];
            }
            public function withHeader(string $name, $value): static
            {
                return $this;
            }
            public function withAddedHeader(string $name, $value): static
            {
                return $this;
            }
            public function withoutHeader(string $name): static
            {
                return $this;
            }
            public function getBody(): \Psr\Http\Message\StreamInterface
            {
                throw new \RuntimeException();
            }
            public function withBody(\Psr\Http\Message\StreamInterface $body): static
            {
                return $this;
            }
            public function getRequestTarget(): string
            {
                return '/';
            }
            public function withRequestTarget(string $requestTarget): static
            {
                return $this;
            }
            public function getMethod(): string
            {
                return 'GET';
            }
            public function withMethod(string $method): static
            {
                return $this;
            }
            public function getUri(): \Psr\Http\Message\UriInterface
            {
                throw new \RuntimeException();
            }
            public function withUri(\Psr\Http\Message\UriInterface $uri, bool $preserveHost = false): static
            {
                return $this;
            }
            public function getServerParams(): array
            {
                return [];
            }
            public function getCookieParams(): array
            {
                return [];
            }
            public function withCookieParams(array $cookies): static
            {
                return $this;
            }
            public function withQueryParams(array $query): static
            {
                return $this;
            }
            public function getUploadedFiles(): array
            {
                return [];
            }
            public function withUploadedFiles(array $uploadedFiles): static
            {
                return $this;
            }
            public function getParsedBody(): mixed
            {
                return null;
            }
            public function withParsedBody($data): static
            {
                return $this;
            }
            public function getAttributes(): array
            {
                return $this->attributes;
            }
            public function withAttribute(string $name, $value): static
            {
                return $this;
            }
            public function withoutAttribute(string $name): static
            {
                return $this;
            }
        };
    }

    /**
     * @param array<string, string> $metadataEntries
     */
    private function mockGrpcRequest(array $metadataEntries): object
    {
        $metadata = new class ($metadataEntries) {
            public function __construct(private readonly array $entries) {}

            public function get(string $key): ?string
            {
                return $this->entries[strtolower($key)] ?? null;
            }
        };

        return new class ($metadata) {
            public function __construct(public readonly object $metadata) {}
        };
    }

    // ── 4.1.0: case-insensitive schemes, opt-in untrusted sources ────────

    public function testHttpSchemeTokenIsCaseInsensitive(): void
    {
        $extractor = new HttpCredentialExtractor();

        $bearer = $extractor->extract($this->mockRequest(headers: ['Authorization' => 'bearer abc.def.ghi']));
        $basic = $extractor->extract($this->mockRequest(headers: ['Authorization' => 'BASIC ' . base64_encode('a:b')]));

        self::assertInstanceOf(BearerToken::class, $bearer);
        self::assertInstanceOf(BasicCredential::class, $basic);
    }

    public function testHttpIgnoresQueryApiKeyByDefault(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => 'leaks-into-logs']);

        self::assertNull((new HttpCredentialExtractor())->extract($request));
    }

    public function testHttpRejectsBasicWithControlCharacters(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Basic ' . base64_encode("admin\x00:secret")]);

        self::assertNull((new HttpCredentialExtractor())->extract($request));
    }

    public function testMetadataIgnoresCertificateMetadataByDefault(): void
    {
        $spoofed = $this->mockGrpcRequest(['x-validated-client-cert' => 'CN=admin', 'x-client-cert-dn' => 'CN=admin']);

        self::assertNull((new MetadataCredentialExtractor())->extract($spoofed));
    }

    public function testMetadataSchemeTokenIsCaseInsensitive(): void
    {
        $credential = (new MetadataCredentialExtractor())->extract($this->mockGrpcRequest(['authorization' => 'bearer grpc-jwt']));

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('grpc-jwt', $credential->token);
    }

    public function testHandshakeNormalizesHeaderNamesAndIgnoresNonStrings(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['Authorization' => 'BEARER ws-jwt']);
        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('ws-jwt', $credential->token);

        self::assertNull($extractor->extract(['authorization' => ['Bearer x'], 'x-api-key' => 42]));
    }

    public function testHandshakeIgnoresBareTokenPrefix(): void
    {
        self::assertNull((new HandshakeCredentialExtractor())->extract(['sec-websocket-protocol' => 'chat, access_token.']));
    }

    public function testMetadataPrefersTheValidatedCertificateOverTheProxyDn(): void
    {
        $credential = (new MetadataCredentialExtractor(trustCertificateMetadata: true))->extract($this->mockGrpcRequest([
            'x-validated-client-cert' => 'CN=validated',
            'x-client-cert-dn' => 'CN=proxy',
            'x-client-cert-hash' => 'ab:cd',
        ]));

        self::assertInstanceOf(ClientCertCredential::class, $credential);
        self::assertSame('CN=validated', $credential->subjectDn);
        self::assertSame('ab:cd', $credential->fingerprint);
    }

    public function testMetadataIgnoresObjectsWithoutMetadata(): void
    {
        self::assertNull((new MetadataCredentialExtractor())->extract(new \stdClass()));
    }

    public function testHttpIgnoresNonStringQueryApiKeys(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => ['a', 'b']]);

        self::assertNull((new HttpCredentialExtractor(apiKeyQueryParam: 'api_key'))->extract($request));
    }

    public function testHandshakeTrimsSubprotocolEntries(): void
    {
        $credential = (new HandshakeCredentialExtractor())->extract(['sec-websocket-protocol' => 'chat.v1 ,  access_token.abc  ']);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('abc', $credential->token);
    }
}
