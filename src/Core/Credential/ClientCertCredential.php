<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Credential;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * The client certificate a TLS terminator (or trusted proxy) verified.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the same credential comes from the
 * HTTP `client_certificate` request attribute or from gRPC metadata.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The certificate chain was
 * verified upstream; this object only carries its identifying fields.
 * `fingerprint` is the SHA-256 digest in hex (separators allowed) and may
 * be empty when the upstream component did not provide it — in that case
 * a validator with fingerprint pinning must reject it.
 *
 * Preconditions: the TLS layer verified the certificate chain; fingerprint
 * is SHA-256 hex or empty.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $cert = new ClientCertCredential(subjectDn: 'CN=billing-svc,O=Acme', fingerprint: 'ab:cd:...');
 *     $cert->commonName(); // 'billing-svc'
 *
 * References: ADR-002; RFC 8705.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8705
 *
 * @api
 */
final readonly class ClientCertCredential implements Credential
{
    public function __construct(
        public string $subjectDn,
        public string $fingerprint = '',
        public string $issuerDn = '',
        public string $serialNumber = '',
    ) {}

    #[\Override]
    public function scheme(): AuthenticationScheme
    {
        return AuthenticationScheme::ClientCert;
    }

    /**
     * CN attribute of the Subject DN, in either RFC 4514 ("CN=a,O=b") or
     * OpenSSL ("/CN=a/O=b") notation; empty string when absent.
     */
    public function commonName(): string
    {
        return preg_match('/CN=([^,\/]+)/', $this->subjectDn, $matches) === 1 ? trim($matches[1]) : '';
    }
}
