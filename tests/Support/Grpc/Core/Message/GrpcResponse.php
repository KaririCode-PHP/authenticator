<?php

declare(strict_types=1);

namespace KaririCode\Grpc\Core\Message;

use KaririCode\Grpc\Enum\StatusCode;

/**
 * TEST STUB — minimal mirror of the kariricode/grpc 4.0 public API used by
 * GrpcAuthenticationInterceptor (checked against the 4.0 source on
 * 2026-09-30). kariricode/grpc is not on Packagist yet; replace this
 * directory with a require-dev on the real package once it is published.
 */
final readonly class GrpcResponse
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public array $payload = [],
        public Status $status = new Status(StatusCode::Ok),
    ) {}

    /**
     * @param array<string, mixed> $payload
     */
    public static function ok(array $payload = []): self
    {
        return new self($payload, Status::ok());
    }

    public static function error(Status $status): self
    {
        return new self([], $status);
    }
}
