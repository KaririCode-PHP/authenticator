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
final readonly class Status
{
    public function __construct(
        public StatusCode $code,
        public string $message = '',
    ) {}

    public static function ok(): self
    {
        return new self(StatusCode::Ok);
    }

    public static function unauthenticated(string $message = 'Unauthenticated'): self
    {
        return new self(StatusCode::Unauthenticated, $message);
    }

    public static function unavailable(string $message = 'Service unavailable'): self
    {
        return new self(StatusCode::Unavailable, $message);
    }
}
