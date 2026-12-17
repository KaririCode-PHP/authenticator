<?php

declare(strict_types=1);

namespace KaririCode\Grpc\Core\Message;

/**
 * TEST STUB — minimal mirror of the kariricode/grpc 4.0 public API used by
 * GrpcAuthenticationInterceptor (checked against the 4.0 source on
 * 2026-09-30). kariricode/grpc is not on Packagist yet; replace this
 * directory with a require-dev on the real package once it is published.
 */
final readonly class GrpcRequest
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public string $service,
        public string $method,
        public array $payload = [],
        public Metadata $metadata = new Metadata(),
    ) {}

    public function withMetadata(Metadata $metadata): self
    {
        return new self($this->service, $this->method, $this->payload, $metadata);
    }
}
