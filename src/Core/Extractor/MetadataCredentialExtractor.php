<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Extractor;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * Finds the credential in gRPC request metadata.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the gRPC adapter of the extraction
 * stage. The request is read by duck typing — any object with a public
 * `metadata` property exposing get(string): ?string (kariricode/grpc's
 * GrpcRequest) — so kariricode/grpc stays optional.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Order of precedence:
 *   1. `authorization: Bearer …` (scheme case-insensitive, RFC 9110 §11.1)
 *   2. client-certificate metadata — ONLY when trustCertificateMetadata
 *      is true: `x-validated-client-cert` (written by kariricode/grpc's
 *      MutualTlsInterceptor), then `x-client-cert-dn` (written by a TLS
 *      proxy), with `x-client-cert-hash` as fingerprint.
 *
 * Metadata is client-controlled: without a component that overwrites or
 * strips those keys, any caller could claim any certificate. Enable the
 * flag only behind MutualTlsInterceptor in required mode or a proxy that
 * removes client-supplied values (ADR-002).
 *
 * Preconditions: enable trustCertificateMetadata only behind a component
 * that overwrites or strips the certificate keys.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Extractor\MetadataCredentialExtractor;
 *
 * $call = new class () {
 *     public object $metadata;
 *
 *     public function __construct()
 *     {
 *         $this->metadata = new class () {
 *             public function get(string $key): ?string
 *             {
 *                 return $key === 'authorization' ? 'Bearer kat_9b1d4e' : null;
 *             }
 *         };
 *     }
 * };
 *
 * $credential = (new MetadataCredentialExtractor())->extract($call);
 *
 * assert($credential instanceof BearerToken && $credential->token === 'kat_9b1d4e');
 * ```
 *
 * References: ADR-002; ADR-007.
 *
 * @see https://grpc.io/docs/guides/metadata/
 *
 * @api
 */
final readonly class MetadataCredentialExtractor implements CredentialExtractor
{
    public function __construct(
        private bool $trustCertificateMetadata = false,
    ) {}

    #[\Override]
    public function extract(mixed $source): ?Credential
    {
        $metadata = self::metadataOf($source);
        if ($metadata === null) {
            return null;
        }

        $bearer = AuthenticationScheme::Bearer->credentialsFrom(self::read($metadata, 'authorization') ?? '');
        if ($bearer !== null) {
            return new BearerToken($bearer);
        }

        return $this->trustCertificateMetadata ? self::certificate($metadata) : null;
    }

    private static function certificate(object $metadata): ?ClientCertCredential
    {
        $subjectDn = self::read($metadata, 'x-validated-client-cert') ?? self::read($metadata, 'x-client-cert-dn');
        if ($subjectDn === null) {
            return null;
        }

        return new ClientCertCredential(
            subjectDn: $subjectDn,
            fingerprint: self::read($metadata, 'x-client-cert-hash') ?? '',
        );
    }

    private static function metadataOf(mixed $source): ?object
    {
        if (!is_object($source) || !property_exists($source, 'metadata')) {
            return null;
        }

        return is_object($source->metadata) && method_exists($source->metadata, 'get') ? $source->metadata : null;
    }

    private static function read(object $metadata, string $key): ?string
    {
        if (!method_exists($metadata, 'get')) {
            return null;
        }

        return self::text($metadata->get($key));
    }

    /** The value when it is a non-empty string; metadata values are untyped. */
    private static function text(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
