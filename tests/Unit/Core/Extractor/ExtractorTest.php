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
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ExtractorTest extends TestCase
{
    // ── HttpCredentialExtractor ──────────────────────────────────────────

    #[Test]
    public function httpExtractsBearerToken(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Bearer my-jwt-token']);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-jwt-token', $credential->token);
    }

    #[Test]
    public function httpExtractsBasicAuth(): void
    {
        $encoded = base64_encode('admin:secret');
        $request = $this->mockRequest(headers: ['Authorization' => "Basic {$encoded}"]);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BasicCredential::class, $credential);
        self::assertSame('admin', $credential->username);
        self::assertSame('secret', $credential->password);
    }

    #[Test]
    public function httpExtractsApiKeyFromHeader(): void
    {
        $request = $this->mockRequest(headers: ['X-API-Key' => 'sk_live_abc']);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('sk_live_abc', $credential->key);
        self::assertSame('header', $credential->source);
    }

    #[Test]
    public function httpExtractsApiKeyFromQuery(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => 'query-key-123']);
        $extractor = new HttpCredentialExtractor(apiKeyQueryParam: 'api_key');

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('query-key-123', $credential->key);
        self::assertSame('query', $credential->source);
    }

    #[Test]
    public function httpExtractsClientCertFromAttribute(): void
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

    #[Test]
    public function httpPriorityBearerOverApiKey(): void
    {
        $request = $this->mockRequest(headers: [
            'Authorization' => 'Bearer jwt-token',
            'X-API-Key' => 'api-key',
        ]);
        $extractor = new HttpCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
    }

    #[Test]
    public function httpReturnsNullForNoCredentials(): void
    {
        $request = $this->mockRequest();
        $extractor = new HttpCredentialExtractor();

        self::assertNull($extractor->extract($request));
    }

    #[Test]
    public function httpReturnsNullForNonPsrRequest(): void
    {
        $extractor = new HttpCredentialExtractor();

        self::assertNull($extractor->extract('not-a-request'));
    }

    #[Test]
    public function httpEmptyBearerReturnsNull(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Bearer ']);
        $extractor = new HttpCredentialExtractor();

        // "Bearer " with trailing space but no token
        $credential = $extractor->extract($request);

        // Should fall through to next extraction method or return null
        self::assertTrue($credential === null || !($credential instanceof BearerToken));
    }

    // ── MetadataCredentialExtractor ──────────────────────────────────────

    #[Test]
    public function metadataExtractsBearerToken(): void
    {
        $request = $this->mockGrpcRequest(['authorization' => 'Bearer grpc-jwt']);
        $extractor = new MetadataCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('grpc-jwt', $credential->token);
    }

    #[Test]
    public function metadataExtractsValidatedCert(): void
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

    #[Test]
    public function metadataExtractsRawCertDn(): void
    {
        $request = $this->mockGrpcRequest(['x-client-cert-dn' => 'CN=proxy-svc']);
        $extractor = new MetadataCredentialExtractor(trustCertificateMetadata: true);

        $credential = $extractor->extract($request);

        self::assertInstanceOf(ClientCertCredential::class, $credential);
        self::assertSame('CN=proxy-svc', $credential->subjectDn);
    }

    #[Test]
    public function metadataPriorityBearerOverCert(): void
    {
        $request = $this->mockGrpcRequest([
            'authorization' => 'Bearer jwt',
            'x-validated-client-cert' => 'CN=svc',
        ]);
        $extractor = new MetadataCredentialExtractor();

        $credential = $extractor->extract($request);

        self::assertInstanceOf(BearerToken::class, $credential);
    }

    #[Test]
    public function metadataReturnsNullForEmptyMetadata(): void
    {
        $request = $this->mockGrpcRequest([]);
        $extractor = new MetadataCredentialExtractor();

        self::assertNull($extractor->extract($request));
    }

    #[Test]
    public function metadataReturnsNullForNonObject(): void
    {
        $extractor = new MetadataCredentialExtractor();

        self::assertNull($extractor->extract('string'));
    }

    #[Test]
    public function metadataWithoutAGetterIsNoMetadata(): void
    {
        $request = new class (new \stdClass()) {
            public function __construct(public readonly object $metadata) {}
        };

        self::assertNull((new MetadataCredentialExtractor())->extract($request));
    }

    #[Test]
    public function onlyANonEmptyStringIsAMetadataValue(): void
    {
        $metadata = new class {
            public function get(string $key): mixed
            {
                return $key === 'authorization' ? '' : 42;
            }
        };
        $request = new class ($metadata) {
            public function __construct(public readonly object $metadata) {}
        };

        self::assertNull((new MetadataCredentialExtractor(trustCertificateMetadata: true))->extract($request));
    }

    // ── HandshakeCredentialExtractor ─────────────────────────────────────

    #[Test]
    public function handshakeExtractsBearerFromAuthorization(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['authorization' => 'Bearer ws-jwt']);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('ws-jwt', $credential->token);
    }

    #[Test]
    public function handshakeExtractsTokenFromSubprotocol(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract([
            'sec-websocket-protocol' => 'access_token.my-jwt-token, graphql-ws',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-jwt-token', $credential->token);
    }

    #[Test]
    public function handshakeExtractsApiKey(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['x-api-key' => 'ws-key-123']);

        self::assertInstanceOf(ApiKeyCredential::class, $credential);
        self::assertSame('ws-key-123', $credential->key);
    }

    #[Test]
    public function handshakePriorityBearerOverSubprotocol(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract([
            'authorization' => 'Bearer jwt-from-header',
            'sec-websocket-protocol' => 'access_token.jwt-from-proto',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('jwt-from-header', $credential->token);
    }

    #[Test]
    public function handshakeReturnsNullForEmptyHeaders(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        self::assertNull($extractor->extract([]));
    }

    #[Test]
    public function handshakeReturnsNullForNonArray(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        self::assertNull($extractor->extract(new \stdClass()));
    }

    #[Test]
    public function handshakeCustomTokenPrefix(): void
    {
        $extractor = new HandshakeCredentialExtractor(tokenProtocolPrefix: 'token.');

        $credential = $extractor->extract([
            'sec-websocket-protocol' => 'token.my-custom-jwt',
        ]);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('my-custom-jwt', $credential->token);
    }

    // ── ChainExtractor ───────────────────────────────────────────────────

    #[Test]
    public function chainTriesExtractorsInOrder(): void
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

    #[Test]
    public function chainFallsToSecondExtractor(): void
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

    #[Test]
    public function chainReturnsNullWhenNoMatch(): void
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

    #[Test]
    public function httpSchemeTokenIsCaseInsensitive(): void
    {
        $extractor = new HttpCredentialExtractor();

        $bearer = $extractor->extract($this->mockRequest(headers: ['Authorization' => 'bearer abc.def.ghi']));
        $basic = $extractor->extract($this->mockRequest(headers: ['Authorization' => 'BASIC ' . base64_encode('a:b')]));

        self::assertInstanceOf(BearerToken::class, $bearer);
        self::assertInstanceOf(BasicCredential::class, $basic);
    }

    #[Test]
    #[Group('fail-closed')]
    public function httpIgnoresQueryApiKeyByDefault(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => 'leaks-into-logs']);

        self::assertNull((new HttpCredentialExtractor())->extract($request));
    }

    #[Test]
    #[Group('fail-closed')]
    public function httpRejectsBasicWithControlCharacters(): void
    {
        $request = $this->mockRequest(headers: ['Authorization' => 'Basic ' . base64_encode("admin\x00:secret")]);

        self::assertNull((new HttpCredentialExtractor())->extract($request));
    }

    #[Test]
    #[Group('fail-closed')]
    public function metadataIgnoresCertificateMetadataByDefault(): void
    {
        $spoofed = $this->mockGrpcRequest(['x-validated-client-cert' => 'CN=admin', 'x-client-cert-dn' => 'CN=admin']);

        self::assertNull((new MetadataCredentialExtractor())->extract($spoofed));
    }

    #[Test]
    public function metadataSchemeTokenIsCaseInsensitive(): void
    {
        $credential = (new MetadataCredentialExtractor())->extract($this->mockGrpcRequest(['authorization' => 'bearer grpc-jwt']));

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('grpc-jwt', $credential->token);
    }

    #[Test]
    public function handshakeNormalizesHeaderNamesAndIgnoresNonStrings(): void
    {
        $extractor = new HandshakeCredentialExtractor();

        $credential = $extractor->extract(['Authorization' => 'BEARER ws-jwt']);
        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('ws-jwt', $credential->token);

        self::assertNull($extractor->extract(['authorization' => ['Bearer x'], 'x-api-key' => 42]));
    }

    #[Test]
    public function handshakeIgnoresBareTokenPrefix(): void
    {
        self::assertNull((new HandshakeCredentialExtractor())->extract(['sec-websocket-protocol' => 'chat, access_token.']));
    }

    #[Test]
    public function metadataPrefersTheValidatedCertificateOverTheProxyDn(): void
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

    #[Test]
    public function metadataIgnoresObjectsWithoutMetadata(): void
    {
        self::assertNull((new MetadataCredentialExtractor())->extract(new \stdClass()));
    }

    #[Test]
    public function httpIgnoresNonStringQueryApiKeys(): void
    {
        $request = $this->mockRequest(queryParams: ['api_key' => ['a', 'b']]);

        self::assertNull((new HttpCredentialExtractor(apiKeyQueryParam: 'api_key'))->extract($request));
    }

    #[Test]
    public function handshakeTrimsSubprotocolEntries(): void
    {
        $credential = (new HandshakeCredentialExtractor())->extract(['sec-websocket-protocol' => 'chat.v1 ,  access_token.abc  ']);

        self::assertInstanceOf(BearerToken::class, $credential);
        self::assertSame('abc', $credential->token);
    }
}
