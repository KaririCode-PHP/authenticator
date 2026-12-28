<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * How a credential was presented, independently of the protocol that
 * carried it.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): HTTP, gRPC and WebSocket
 * extractors all map their transport onto the first four schemes; the
 * login layer adds Password for the identities it builds after checking a
 * principal and a password (ADR-012).
 *
 * Spec v4.3.3 E-003: backed enum — the string values are an external
 * contract: they label metrics and logs, and "Bearer"/"Basic" are the
 * IANA-registered auth-scheme tokens.
 *
 * The scheme token of an Authorization value is matched
 * case-insensitively, as RFC 9110 §11.1 requires:
 *
 * Preconditions: credentialsFrom() matches the scheme token
 * case-insensitively and needs at least one space before the credentials.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 *
 * assert(AuthenticationScheme::Bearer->credentialsFrom('bearer kat_9b1d4e') === 'kat_9b1d4e');
 * assert(AuthenticationScheme::Basic->credentialsFrom('Bearer kat_9b1d4e') === null);
 * ```
 *
 * References: RFC 9110 §11.1, §11.4; IANA HTTP Authentication Scheme
 * Registry.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11.1
 * @see https://www.iana.org/assignments/http-authschemes/http-authschemes.xhtml
 *
 * @api
 */
enum AuthenticationScheme: string
{
    /** RFC 6750 — OAuth 2.0 bearer token (JWT or opaque). */
    case Bearer = 'Bearer';

    /** RFC 7617 — base64-encoded user-id:password. */
    case Basic = 'Basic';

    /** API key in a custom header (or, when enabled, a query parameter). */
    case ApiKey = 'ApiKey';

    /** mTLS client certificate; the Subject DN becomes the identity. */
    case ClientCert = 'ClientCert';

    /** A login with a password this application checks itself. */
    case Password = 'Password';

    /** A login an external identity provider vouches for (OAuth 2.0, OpenID Connect). */
    case Federated = 'Federated';

    /**
     * Authorization header prefix for the schemes carried in that header;
     * null for ApiKey and ClientCert, which do not use it.
     */
    public function authorizationPrefix(): ?string
    {
        return match ($this) {
            self::Bearer => 'Bearer ',
            self::Basic => 'Basic ',
            self::ApiKey, self::ClientCert, self::Password, self::Federated => null,
        };
    }

    /**
     * Credentials part of an Authorization value that uses this scheme.
     *
     * Grammar: credentials = auth-scheme [ 1*SP token68 ] (RFC 9110 §11.4).
     * Returns null when the value belongs to another scheme, when the
     * credentials part is empty, or for schemes without a prefix.
     */
    public function credentialsFrom(string $authorization): ?string
    {
        $prefix = $this->authorizationPrefix();
        if ($prefix === null || strncasecmp($authorization, $prefix, strlen($prefix)) !== 0) {
            return null;
        }

        $credentials = trim(substr($authorization, strlen($prefix)), ' ');

        return $credentials !== '' ? $credentials : null;
    }
}
