<?php

declare(strict_types=1);

namespace KaririCode\Grpc\Contract;

use KaririCode\Grpc\Core\Message\GrpcRequest;
use KaririCode\Grpc\Core\Message\GrpcResponse;

/**
 * TEST STUB — minimal mirror of the kariricode/grpc 4.0 public API used by
 * GrpcAuthenticationInterceptor (checked against the 4.0 source on
 * 2026-09-30). kariricode/grpc is not on Packagist yet; replace this
 * directory with a require-dev on the real package once it is published.
 */
interface Interceptor
{
    /**
     * @param callable(GrpcRequest): GrpcResponse $next
     */
    public function intercept(GrpcRequest $request, callable $next): GrpcResponse;
}
