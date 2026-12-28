<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Grpc\Contract\Interceptor;
use KaririCode\Grpc\Core\Message\GrpcRequest;
use KaririCode\Grpc\Core\Message\GrpcResponse;
use KaririCode\Grpc\Core\Message\Status;

/**
 * gRPC interceptor that authenticates the call or answers UNAUTHENTICATED.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the gRPC adapter around any
 * {@see Authenticator}; implements kariricode/grpc's Interceptor contract,
 * so it goes into an InterceptorPipeline, through its constructor or
 * with(). Loading this class requires kariricode/grpc.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Trust boundary: the
 * identity metadata keys below are written only here — values a client
 * sent under the same names are removed before the call continues, so a
 * handler can trust them. On success the subject and the JSON-encoded
 * claims are added. Optional mode only lets calls without any credential
 * through; InternalError maps to UNAVAILABLE (14), every other failure to
 * UNAUTHENTICATED (16), both with the vague client message.
 *
 * Preconditions: runs before any handler that reads the identity metadata.
 *
 * Thread-safety: immutable.
 *
 * Side effects: rewrites the request metadata: removes, then adds,
 * x-identity-subject and x-identity-claims.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\Authenticator;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\GrpcAuthenticationInterceptor;
 * use KaririCode\Grpc\Core\Handler\InterceptorPipeline;
 * use KaririCode\Grpc\Core\Message\GrpcRequest;
 * use KaririCode\Grpc\Core\Message\GrpcResponse;
 *
 * $authenticator = new class implements Authenticator {
 *     public function authenticate(mixed $source): AuthenticationResult
 *     {
 *         return AuthenticationResult::success(new Identity('u-42', AuthenticationScheme::Bearer));
 *     }
 * };
 * $pipeline = new InterceptorPipeline([new GrpcAuthenticationInterceptor($authenticator)]);
 * $handler = fn (GrpcRequest $request): GrpcResponse => GrpcResponse::ok(
 *     (string) $request->metadata->get(GrpcAuthenticationInterceptor::SUBJECT_KEY),
 * );
 *
 * $response = $pipeline->process(new GrpcRequest('shop.Orders', 'List'), $handler);
 *
 * assert($response->message === 'u-42');
 * ```
 *
 * References: ADR-007; gRPC status codes.
 *
 * @see https://grpc.io/docs/guides/status-codes/
 *
 * @api
 */
final readonly class GrpcAuthenticationInterceptor implements Interceptor
{
    public const string SUBJECT_KEY = 'x-identity-subject';
    public const string CLAIMS_KEY = 'x-identity-claims';

    /**
     * @param bool $optional Let calls without any credential through as anonymous
     */
    public function __construct(
        private Authenticator $authenticator,
        private bool $optional = false,
    ) {}

    #[\Override]
    public function intercept(GrpcRequest $request, \Closure $next): GrpcResponse
    {
        $result = $this->authenticator->authenticate($request);

        $metadata = $request->metadata
            ->withoutKey(self::SUBJECT_KEY)
            ->withoutKey(self::CLAIMS_KEY);

        if ($result->authenticated) {
            $metadata = $metadata
                ->withValue(self::SUBJECT_KEY, $result->identity->subject)
                ->withValue(self::CLAIMS_KEY, json_encode($result->identity->claims, JSON_THROW_ON_ERROR));

            return $next($request->withMetadata($metadata));
        }

        if ($this->optional && $result->reason === FailureReason::MissingCredential) {
            return $next($request->withMetadata($metadata));
        }

        $reason = $result->reason ?? FailureReason::MissingCredential;

        return GrpcResponse::error(
            $reason === FailureReason::InternalError
                ? Status::unavailable($reason->clientMessage())
                : Status::unauthenticated($reason->clientMessage()),
        );
    }
}
