<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\InvalidRealmException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 middleware that authenticates the request or answers 401/503.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the HTTP adapter around any
 * {@see Authenticator}. Responses are built by an injected PSR-17 factory
 * (kariricode/http's HttpFactory, nyholm/psr7, …), so no concrete PSR-7
 * implementation is assumed.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Side effects: adds
 * the `auth_result` and `identity` request attributes. Behaviour:
 *   - authenticated → next handler
 *   - optional mode + no credential at all → next handler, anonymous
 *   - InternalError → 503, no challenge
 *   - anything else (including invalid credentials in optional mode,
 *     RFC 6750 §3.1) → 401 with a WWW-Authenticate challenge, which
 *     RFC 9110 §11.6.1 makes mandatory: `Basic realm=…, charset="UTF-8"`
 *     for Basic (RFC 7617 §2.1), otherwise `Bearer realm=…`, plus
 *     `error="invalid_token"` when a credential was presented (RFC 6750 §3)
 * Bodies are RFC 9457 problem details (`application/problem+json`, the
 * shape kariricode/http's ProblemDetails writes) with a deliberately vague
 * `detail` and no component code, and carry `Cache-Control: no-store`.
 *
 * Preconditions: the PSR-17 factory produces responses with writable bodies.
 *
 * Thread-safety: immutable.
 *
 * Side effects: adds the auth_result and identity request attributes; writes
 * the body of rejection responses.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\AuthenticationPipeline;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;
 * use Nyholm\Psr7\Factory\Psr17Factory;
 * use Nyholm\Psr7\Response;
 * use Nyholm\Psr7\ServerRequest;
 * use Psr\Http\Message\ResponseInterface;
 * use Psr\Http\Message\ServerRequestInterface;
 * use Psr\Http\Server\RequestHandlerInterface;
 *
 * $pipeline = new AuthenticationPipeline(new HttpCredentialExtractor(),
 *     ApiKeyValidator::fromPlaintext(['warehouse' => 'demo-key']), new ClaimsIdentityProvider());
 * $middleware = new HttpAuthenticationMiddleware($pipeline, new Psr17Factory(), realm: 'orders');
 * $handler = new class implements RequestHandlerInterface {
 *     public function handle(ServerRequestInterface $request): ResponseInterface
 *     {
 *         $identity = $request->getAttribute(HttpAuthenticationMiddleware::IDENTITY_ATTRIBUTE);
 *
 *         return new Response(200, body: $identity->subject);
 *     }
 * };
 *
 * $request = new ServerRequest('GET', '/orders');
 * $granted = $middleware->process($request->withHeader('X-API-Key', 'demo-key'), $handler);
 * $refused = $middleware->process($request, $handler);
 *
 * assert((string) $granted->getBody() === 'warehouse');
 * assert($refused->getStatusCode() === 401);
 * assert($refused->getHeaderLine('WWW-Authenticate') === 'Bearer realm="orders"');
 * ```
 *
 * References: ADR-007; RFC 6750 §3; RFC 9110 §11.6.1; RFC 9457 §3;
 * kariricode/http ADR-008.
 *
 * @see https://www.php-fig.org/psr/psr-15/
 * @see https://www.rfc-editor.org/rfc/rfc6750#section-3
 *
 * @api
 */
final readonly class HttpAuthenticationMiddleware implements MiddlewareInterface
{
    public const string IDENTITY_ATTRIBUTE = 'identity';
    public const string RESULT_ATTRIBUTE = 'auth_result';

    /**
     * @param bool   $optional Let requests without any credential through as anonymous
     * @param string $realm    Realm announced in WWW-Authenticate challenges
     *
     * @throws InvalidRealmException when the realm cannot be sent as a quoted-string
     */
    public function __construct(
        private Authenticator $authenticator,
        private ResponseFactoryInterface $responseFactory,
        private bool $optional = false,
        private string $realm = 'api',
    ) {
        if ($realm === '' || preg_match('/["\\\\\x00-\x1F\x7F]/', $realm) === 1) {
            throw InvalidRealmException::unprintable();
        }
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $result = $this->authenticator->authenticate($request);

        $request = $request
            ->withAttribute(self::RESULT_ATTRIBUTE, $result)
            ->withAttribute(self::IDENTITY_ATTRIBUTE, $result->identity);

        if ($result->authenticated || ($this->optional && $result->reason === FailureReason::MissingCredential)) {
            return $handler->handle($request);
        }

        return $this->reject($result);
    }

    private function reject(AuthenticationResult $result): ResponseInterface
    {
        $reason = $result->reason ?? FailureReason::MissingCredential;
        $status = $reason->httpStatusCode();

        $response = $this->responseFactory->createResponse($status)
            ->withHeader('Content-Type', 'application/problem+json')
            ->withHeader('Cache-Control', 'no-store');

        if ($status === 401) {
            $response = $response->withHeader('WWW-Authenticate', $this->challenge($result->scheme, $reason));
        }

        $response->getBody()->write(json_encode([
            'type' => 'about:blank',
            'title' => $status === 401 ? 'Unauthorized' : 'Service Unavailable',
            'status' => $status,
            'detail' => $reason->clientMessage(),
        ], JSON_THROW_ON_ERROR));

        return $response;
    }

    private function challenge(?AuthenticationScheme $scheme, FailureReason $reason): string
    {
        if ($scheme === AuthenticationScheme::Basic) {
            return sprintf('Basic realm="%s", charset="UTF-8"', $this->realm);
        }

        return $reason === FailureReason::MissingCredential
            ? sprintf('Bearer realm="%s"', $this->realm)
            : sprintf('Bearer realm="%s", error="invalid_token"', $this->realm);
    }
}
