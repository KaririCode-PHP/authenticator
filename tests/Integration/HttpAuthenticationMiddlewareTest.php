<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Integration;

use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Core\Validator\BasicValidator;
use KaririCode\Authenticator\Core\Validator\ChainValidator;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Exception\InvalidRealmException;
use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use KaririCode\Contract\Security\Identity as IdentityContract;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Real PSR-7/PSR-17 objects (nyholm/psr7), real HMAC signatures and a real
 * bcrypt verifier: the whole HTTP path from header to response.
 */
final class HttpAuthenticationMiddlewareTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private Psr17Factory $factory;

    protected function setUp(): void
    {
        $this->factory = new Psr17Factory();
    }

    #[Test]
    public function validTokenReachesTheHandlerWithIdentity(): void
    {
        $handler = $this->handler();
        $token = Jwt::hmac(['sub' => 'user-1', 'roles' => ['admin'], 'exp' => self::NOW + 60]);

        $response = $this->middleware()->process($this->request(['Authorization' => "bearer {$token}"]), $handler);

        self::assertSame(200, $response->getStatusCode());
        $identity = $handler->request?->getAttribute(HttpAuthenticationMiddleware::IDENTITY_ATTRIBUTE);
        self::assertInstanceOf(Identity::class, $identity);
        self::assertSame('user-1', $identity->subject);
        self::assertSame(AuthenticationScheme::Bearer, $identity->scheme);
        self::assertInstanceOf(AuthenticationResult::class, $handler->request?->getAttribute(HttpAuthenticationMiddleware::RESULT_ATTRIBUTE));
    }

    #[Test]
    #[Group('fail-closed')]
    public function missingCredentialGetsABearerChallengeWithoutErrorCode(): void
    {
        $response = $this->middleware()->process($this->request(), $this->handler());

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api"', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertSame('{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication required"}', (string) $response->getBody());
    }

    #[Test]
    #[Group('fail-closed')]
    public function invalidTokenGetsInvalidTokenChallenge(): void
    {
        $forged = Jwt::hmac(['sub' => 'admin', 'exp' => self::NOW + 60], str_repeat('x', 64));

        $response = $this->middleware()->process($this->request(['Authorization' => "Bearer {$forged}"]), $this->handler());

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api", error="invalid_token"', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame('{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication failed"}', (string) $response->getBody(), 'no code that would tell a forged token from a revoked one');
    }

    #[Test]
    #[Group('fail-closed')]
    public function failedBasicCredentialsGetABasicChallenge(): void
    {
        $response = $this->middleware(realm: 'orders')->process(
            $this->request(['Authorization' => 'Basic ' . base64_encode('alice:wrong')]),
            $this->handler(),
        );

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Basic realm="orders", charset="UTF-8"', $response->getHeaderLine('WWW-Authenticate'));
    }

    #[Test]
    public function optionalModeLetsAnonymousRequestsThrough(): void
    {
        $handler = $this->handler();

        $response = $this->middleware(optional: true)->process($this->request(), $handler);

        self::assertSame(200, $response->getStatusCode());
        $identity = $handler->request?->getAttribute(HttpAuthenticationMiddleware::IDENTITY_ATTRIBUTE);
        self::assertInstanceOf(IdentityContract::class, $identity);
        self::assertTrue($identity->isAnonymous());
    }

    #[Test]
    #[Group('fail-closed')]
    public function optionalModeStillRejectsInvalidTokens(): void
    {
        $expired = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW - 3600]);
        $handler = $this->handler();

        $response = $this->middleware(optional: true)->process($this->request(['Authorization' => "Bearer {$expired}"]), $handler);

        self::assertSame(401, $response->getStatusCode());
        self::assertNull($handler->request);
    }

    #[Test]
    #[Group('fail-closed')]
    public function internalErrorsAnswer503WithoutChallenge(): void
    {
        $broken = new AuthenticationPipeline(
            new HttpCredentialExtractor(),
            new JwtValidator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']), clock: new FrozenClock(self::NOW)),
            new class implements \KaririCode\Authenticator\Contract\IdentityProvider {
                public function resolve(array $claims, AuthenticationScheme $scheme): ?IdentityContract
                {
                    throw new \RuntimeException('user store unreachable');
                }
            },
        );
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60]);

        $response = (new HttpAuthenticationMiddleware($broken, $this->factory))
            ->process($this->request(['Authorization' => "Bearer {$token}"]), $this->handler());

        self::assertSame(503, $response->getStatusCode());
        self::assertFalse($response->hasHeader('WWW-Authenticate'));
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertSame('{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"Authentication service unavailable"}', (string) $response->getBody());
    }

    #[Test]
    public function realmIsValidatedAtConstruction(): void
    {
        $this->expectException(InvalidRealmException::class);
        $this->expectExceptionCode(InvalidRealmException::CODE);

        $this->middleware(realm: 'api", error="x');
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private function middleware(bool $optional = false, string $realm = 'api'): HttpAuthenticationMiddleware
    {
        $pipeline = new AuthenticationPipeline(
            new HttpCredentialExtractor(),
            new ChainValidator(
                new JwtValidator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']), clock: new FrozenClock(self::NOW)),
                BasicValidator::fromHashMap(['alice' => ['hash' => password_hash('s3cret', PASSWORD_BCRYPT, ['cost' => 4])]]),
            ),
            new ClaimsIdentityProvider(),
        );

        return new HttpAuthenticationMiddleware($pipeline, $this->factory, $optional, $realm);
    }

    /**
     * @param array<string, string> $headers
     */
    private function request(array $headers = []): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest('GET', 'https://api.example.test/orders');
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $request;
    }

    /** @return RequestHandlerInterface&object{request: ?ServerRequestInterface} */
    private function handler(): RequestHandlerInterface
    {
        return new class ($this->factory) implements RequestHandlerInterface {
            public ?ServerRequestInterface $request = null;

            public function __construct(private readonly Psr17Factory $factory) {}

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->request = $request;

                return $this->factory->createResponse(200);
            }
        };
    }

    #[Test]
    public function requiredModeIsTheDefault(): void
    {
        $pipeline = new AuthenticationPipeline(
            new HttpCredentialExtractor(),
            new JwtValidator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']), clock: new FrozenClock(self::NOW)),
            new ClaimsIdentityProvider(),
        );
        $handler = $this->handler();

        $response = (new HttpAuthenticationMiddleware($pipeline, $this->factory))->process($this->request(), $handler);

        self::assertSame(401, $response->getStatusCode());
        self::assertNull($handler->request);
    }
}
