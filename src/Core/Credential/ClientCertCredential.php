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
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
 *
 * $certificate = new ClientCertCredential(
 *     subjectDn: 'CN=billing-svc,O=Acme',
 *     fingerprint: 'ab:cd:ef:01',
 * );
 *
 * assert($certificate->commonName() === 'billing-svc');
 * ```
 *
 * References: ADR-002, ADR-016; RFC 4514 §2; RFC 8705.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8705
 *
 * @api
 */
final readonly class ClientCertCredential implements Credential
{
    /** One attribute and the separator after it: escapes and quoted strings may hold "," and "+" (RFC 4514 §2.4, RFC 2253 §4). */
    private const string RFC_4514_ATTRIBUTE = '/\G((?:\\\\.|"(?:\\\\.|[^"\\\\])*+"|[^,+"\\\\])++)(?:[,+]|\z)/s';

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
     * CN attribute of a Subject DN in RFC 4514 notation ("CN=a,O=b"); empty
     * when there is none. Only an attribute of its own counts, never the text
     * "CN=" inside the value of another one. The OpenSSL notation escapes
     * nothing: "/O=b/CN=a" is also how it writes the organization "b/CN=a",
     * so a name in it has no CN here (ADR-016, amendment).
     */
    public function commonName(): string
    {
        return str_starts_with($this->subjectDn, '/') ? '' : $this->escapedCommonName();
    }

    /** The CN of the first RDN that has one; empty when the name is not well formed. */
    private function escapedCommonName(): string
    {
        preg_match_all(self::RFC_4514_ATTRIBUTE, $this->subjectDn, $matches);
        if (implode('', $matches[0]) !== $this->subjectDn) {
            return '';
        }

        $value = self::commonNames($matches[1])[0] ?? '';
        if (str_starts_with($value, '"')) {
            $value = substr($value, 1, -1);
        }

        return preg_replace_callback(
            '/\\\\([0-9A-Fa-f]{2}|.)/s',
            static fn(array $escape): string => strlen($escape[1]) === 2 ? chr((int) hexdec($escape[1])) : $escape[1],
            $value,
        ) ?? '';
    }

    /**
     * @param array<string> $attributes
     *
     * @return list<string>
     */
    private static function commonNames(array $attributes): array
    {
        $names = [];
        foreach ($attributes as $attribute) {
            if (preg_match('/\A\s*CN\s*=(.*)\z/is', $attribute, $match) === 1) {
                $names[] = trim($match[1]);
            }
        }

        return $names;
    }
}
