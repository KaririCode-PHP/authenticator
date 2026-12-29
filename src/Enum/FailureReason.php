<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * Why an authentication attempt failed.
 *
 * ARFA 1.3 P5 (Continuous Observability): every failure carries one
 * precise, countable reason and a stable package error code, while
 * clients only ever see the deliberately vague {@see clientMessage()}
 * (OWASP ASVS 5.0 V16 — no sensitive detail in error responses).
 *
 * Spec v4.3.3 E-003: backed enum — the string values are an external
 * contract used as metric/log labels.
 *
 * Preconditions: values and codes are stable: changing one breaks dashboards
 * and alerts.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\FailureReason;
 *
 * $reason = FailureReason::Expired;
 *
 * assert($reason->value === 'expired');   // metric label
 * assert($reason->errorCode() === 8413 && $reason->httpStatusCode() === 401);
 * assert($reason->clientMessage() === 'Token has expired');
 * ```
 *
 * References: ADR-006; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
enum FailureReason: string
{
    case MissingCredential = 'missing_credential';

    /** Unparseable token, bad header parameter, or no validator for the credential type. */
    case MalformedCredential = 'malformed_credential';

    /** Signature mismatch, or a key that may not be used with the token's algorithm. */
    case InvalidSignature = 'invalid_signature';

    case Expired = 'expired';

    case NotYetValid = 'not_yet_valid';

    case InvalidIssuer = 'invalid_issuer';

    case InvalidAudience = 'invalid_audience';

    /** The typ header does not match the expected token type (RFC 8725 §3.11). */
    case InvalidTokenType = 'invalid_token_type';

    /** The issuer revoked the token (by jti or by a cut-off for its subject). */
    case Revoked = 'revoked';

    /** The token ID (jti) was already consumed — replay attempt. */
    case ReplayDetected = 'replay_detected';

    case InvalidApiKey = 'invalid_api_key';

    /** Basic auth rejected by the verifier. */
    case InvalidCredentials = 'invalid_credentials';

    /** Client certificate DN or fingerprint not authorized. */
    case CertificateRejected = 'certificate_rejected';

    /** The token's algorithm is not in the allowlist. */
    case UnsupportedAlgorithm = 'unsupported_algorithm';

    /** No configured key matches the token's kid. */
    case UnknownKeyId = 'unknown_key_id';

    /** Claims were valid but no identity could be resolved from them. */
    case SubjectNotFound = 'subject_not_found';

    /** A pipeline stage threw; the attempt fails closed. */
    case InternalError = 'internal_error';

    /**
     * Client-safe message; intentionally vague so responses do not reveal
     * which check failed.
     */
    public function clientMessage(): string
    {
        return match ($this) {
            self::MissingCredential => 'Authentication required',
            self::Expired => 'Token has expired',
            self::NotYetValid => 'Token is not yet valid',
            self::InternalError => 'Authentication service unavailable',
            default => 'Authentication failed',
        };
    }

    /**
     * HTTP status for this failure: 503 when the service itself failed,
     * 401 for everything the client can fix.
     */
    public function httpStatusCode(): int
    {
        return $this === self::InternalError ? 503 : 401;
    }

    /**
     * Package error code (range 8410–8429, see AuthenticatorException).
     */
    public function errorCode(): int
    {
        return match ($this) {
            self::MissingCredential => 8410,
            self::MalformedCredential => 8411,
            self::InvalidSignature => 8412,
            self::Expired => 8413,
            self::NotYetValid => 8414,
            self::InvalidIssuer => 8415,
            self::InvalidAudience => 8416,
            self::ReplayDetected => 8417,
            self::InvalidApiKey => 8418,
            self::InvalidCredentials => 8419,
            self::CertificateRejected => 8420,
            self::UnsupportedAlgorithm => 8421,
            self::UnknownKeyId => 8422,
            self::SubjectNotFound => 8423,
            self::InternalError => 8424,
            self::InvalidTokenType => 8425,
            self::Revoked => 8426,
        };
    }
}
