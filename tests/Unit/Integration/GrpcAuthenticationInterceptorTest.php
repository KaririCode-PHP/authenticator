<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Integration\GrpcAuthenticationInterceptor;
use KaririCode\Grpc\Contract\Interceptor;
use KaririCode\Grpc\Core\Message\GrpcRequest;
use KaririCode\Grpc\Core\Message\GrpcResponse;
use KaririCode\Grpc\Core\Message\Metadata;
use KaririCode\Grpc\Enum\StatusCode;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Runs against the kariricode/grpc that require-dev installs, not a copy of its
 * API: a copy hid an intercept() the package refuses to load.
 */
final class GrpcAuthenticationInterceptorTest extends TestCase
{
    #[Test]
    public function implementsTheGrpcInterceptorContract(): void
    {
        self::assertInstanceOf(Interceptor::class, new GrpcAuthenticationInterceptor($this->returning(AuthenticationResult::anonymous())));
    }

    #[Test]
    public function successInjectsSubjectAndClaims(): void
    {
        $identity = new Identity('user-1', AuthenticationScheme::Bearer, claims: ['sub' => 'user-1', 'tenant' => 't1']);
        $interceptor = new GrpcAuthenticationInterceptor($this->returning(AuthenticationResult::success($identity)));

        $seen = $this->forward($interceptor, $this->request());

        self::assertSame('user-1', $seen?->metadata->get(GrpcAuthenticationInterceptor::SUBJECT_KEY));
        self::assertSame('{"sub":"user-1","tenant":"t1"}', $seen?->metadata->get(GrpcAuthenticationInterceptor::CLAIMS_KEY));
    }

    #[Test]
    #[Group('fail-closed')]
    public function clientSuppliedIdentityMetadataIsRemovedInOptionalMode(): void
    {
        $interceptor = new GrpcAuthenticationInterceptor(
            $this->returning(AuthenticationResult::failure(FailureReason::MissingCredential)),
            optional: true,
        );

        $seen = $this->forward($interceptor, $this->request([
            GrpcAuthenticationInterceptor::SUBJECT_KEY => 'admin',
            GrpcAuthenticationInterceptor::CLAIMS_KEY => '{"roles":["admin"]}',
        ]));

        self::assertNotNull($seen);
        self::assertFalse($seen->metadata->has(GrpcAuthenticationInterceptor::SUBJECT_KEY));
        self::assertFalse($seen->metadata->has(GrpcAuthenticationInterceptor::CLAIMS_KEY));
    }

    #[Test]
    #[Group('fail-closed')]
    public function optionalModeStillRejectsInvalidCredentials(): void
    {
        $interceptor = new GrpcAuthenticationInterceptor(
            $this->returning(AuthenticationResult::failure(FailureReason::InvalidSignature, '', AuthenticationScheme::Bearer)),
            optional: true,
        );

        $response = $interceptor->intercept($this->request(), $this->neverCalled());

        self::assertSame(StatusCode::Unauthenticated, $response->status->code);
        self::assertSame('Authentication failed', $response->status->message);
    }

    #[Test]
    #[Group('fail-closed')]
    public function missingCredentialIsUnauthenticatedInRequiredMode(): void
    {
        $interceptor = new GrpcAuthenticationInterceptor($this->returning(AuthenticationResult::failure(FailureReason::MissingCredential)));

        self::assertSame(StatusCode::Unauthenticated, $interceptor->intercept($this->request(), $this->neverCalled())->status->code);
    }

    #[Test]
    #[Group('fail-closed')]
    public function internalErrorMapsToUnavailable(): void
    {
        $interceptor = new GrpcAuthenticationInterceptor($this->returning(AuthenticationResult::failure(FailureReason::InternalError)));

        $response = $interceptor->intercept($this->request(), $this->neverCalled());

        self::assertSame(StatusCode::Unavailable, $response->status->code);
        self::assertSame(14, $response->status->code->value);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * @param array<string, string> $metadata
     */
    private function request(array $metadata = []): GrpcRequest
    {
        return new GrpcRequest('orders.OrderService', 'Get', metadata: new Metadata($metadata));
    }

    private function returning(AuthenticationResult $result): Authenticator
    {
        return new class ($result) implements Authenticator {
            public function __construct(private readonly AuthenticationResult $result) {}

            public function authenticate(mixed $source): AuthenticationResult
            {
                return $this->result;
            }
        };
    }

    private function forward(GrpcAuthenticationInterceptor $interceptor, GrpcRequest $request): ?GrpcRequest
    {
        $seen = null;
        $interceptor->intercept($request, static function (GrpcRequest $forwarded) use (&$seen): GrpcResponse {
            $seen = $forwarded;

            return GrpcResponse::ok();
        });

        return $seen;
    }

    private function neverCalled(): \Closure
    {
        return static function (GrpcRequest $request): GrpcResponse {
            throw new \LogicException('The call must not reach the handler');
        };
    }
}
