<?php

declare(strict_types=1);

namespace KaririCode\Grpc\Core\Message;

/**
 * TEST STUB — minimal mirror of the kariricode/grpc 4.0 public API used by
 * GrpcAuthenticationInterceptor (checked against the 4.0 source on
 * 2026-09-30). kariricode/grpc is not on Packagist yet; replace this
 * directory with a require-dev on the real package once it is published.
 */
final readonly class Metadata
{
    /** @var array<string, list<string>> */
    private array $pairs;

    /**
     * @param array<string, string|list<string>> $pairs
     */
    public function __construct(array $pairs = [])
    {
        $normalized = [];
        foreach ($pairs as $key => $value) {
            $normalized[strtolower(trim($key))] = is_array($value) ? $value : [$value];
        }
        $this->pairs = $normalized;
    }

    public function get(string $key, ?string $default = null): ?string
    {
        return $this->pairs[strtolower($key)][0] ?? $default;
    }

    public function has(string $key): bool
    {
        return isset($this->pairs[strtolower($key)]);
    }

    public function withValue(string $key, string $value): self
    {
        $pairs = $this->pairs;
        $pairs[strtolower($key)] = [$value];

        return new self($pairs);
    }

    public function withoutKey(string $key): self
    {
        $pairs = $this->pairs;
        unset($pairs[strtolower($key)]);

        return new self($pairs);
    }
}
