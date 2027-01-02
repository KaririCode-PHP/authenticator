<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;

/**
 * Authorizes mTLS client certificates by Subject DN and SHA-256
 * fingerprint, and maps their CN to roles.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the certificate may come from HTTP
 * or gRPC; chain verification already happened in the TLS layer.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Fail closed (Spec V4.3
 * §8.3): once fingerprints are pinned, a credential without a fingerprint
 * is rejected — it cannot prove which certificate it came from.
 * Fingerprints are compared case-insensitively with ':' and spaces
 * ignored. DNs are compared as exact strings: configure them in the
 * notation your TLS terminator emits. Roles and scopes follow the CN of an
 * RFC 4514 name; without one, and for a name in the OpenSSL notation
 * ("/O=Acme/CN=admin"), the mapping gives none (ADR-016, amendment).
 *
 * Preconditions: DNs are compared as exact strings in the notation of the
 * TLS terminator; with both allowlists empty, every certificate the TLS
 * layer accepted passes, so name at least one DN or fingerprint.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
 * use KaririCode\Authenticator\Core\Validator\ClientCertValidator;
 *
 * $validator = new ClientCertValidator(
 *     allowedDns: ['CN=billing-svc,O=Acme'],
 *     allowedFingerprints: ['AB:CD:EF:01'],
 *     cnRoleMapping: ['billing-svc' => ['roles' => ['service']]],
 * );
 *
 * $certificate = new ClientCertCredential('CN=billing-svc,O=Acme', fingerprint: 'abcdef01');
 *
 * assert($validator->validate($certificate)->claims['roles'] === ['service']);
 * ```
 *
 * References: ADR-016; RFC 4514; RFC 8705; Spec v4.3.3 §8.3.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8705
 *
 * @api
 */
final readonly class ClientCertValidator implements TokenValidator
{
    /** @var list<string> lowercase hex without separators */
    private array $pinnedFingerprints;

    /**
     * @param list<string>                                                  $allowedDns          Empty = any DN
     * @param list<string>                                                  $allowedFingerprints Empty = no pinning
     * @param array<string, array{roles?: list<string>, scopes?: list<string>}> $cnRoleMapping
     */
    public function __construct(
        private array $allowedDns = [],
        array $allowedFingerprints = [],
        private array $cnRoleMapping = [],
    ) {
        $this->pinnedFingerprints = array_map(self::normalizeFingerprint(...), $allowedFingerprints);
    }

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $credential instanceof ClientCertCredential;
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        if (!$credential instanceof ClientCertCredential) {
            return ValidationResult::failure(FailureReason::MalformedCredential, 'Not a ClientCertCredential');
        }

        $rejection = $this->rejectionReason($credential);
        if ($rejection !== null) {
            return ValidationResult::failure(FailureReason::CertificateRejected, $rejection);
        }

        $commonName = $credential->commonName();
        $mapping = $commonName === '' ? [] : ($this->cnRoleMapping[$commonName] ?? []);

        return ValidationResult::success([
            'sub' => $credential->subjectDn,
            'cn' => $commonName,
            'issuer' => $credential->issuerDn,
            'roles' => $mapping['roles'] ?? [],
            'scopes' => $mapping['scopes'] ?? [],
        ]);
    }

    private function rejectionReason(ClientCertCredential $credential): ?string
    {
        if ($credential->subjectDn === '') {
            return 'Empty Subject DN';
        }

        if ($this->allowedDns !== [] && !in_array($credential->subjectDn, $this->allowedDns, true)) {
            return 'Subject DN not allowed';
        }

        if ($this->pinnedFingerprints === []) {
            return null;
        }

        if ($credential->fingerprint === '') {
            return 'Fingerprint required by the pinning policy';
        }

        $presented = self::normalizeFingerprint($credential->fingerprint);

        return array_any($this->pinnedFingerprints, static fn(string $pinned): bool => hash_equals($pinned, $presented))
            ? null
            : 'Fingerprint not trusted';
    }

    private static function normalizeFingerprint(string $fingerprint): string
    {
        return strtolower(str_replace([':', ' '], '', $fingerprint));
    }
}
