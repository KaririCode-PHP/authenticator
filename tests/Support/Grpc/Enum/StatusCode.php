<?php

declare(strict_types=1);

namespace KaririCode\Grpc\Enum;

/**
 * TEST STUB — minimal mirror of the kariricode/grpc 4.0 public API used by
 * GrpcAuthenticationInterceptor (checked against the 4.0 source on
 * 2026-09-30). kariricode/grpc is not on Packagist yet; replace this
 * directory with a require-dev on the real package once it is published.
 */
enum StatusCode
{
    case Ok;
    case Unavailable;
    case Unauthenticated;

    public function numericCode(): int
    {
        return match ($this) {
            self::Ok => 0,
            self::Unavailable => 14,
            self::Unauthenticated => 16,
        };
    }
}
