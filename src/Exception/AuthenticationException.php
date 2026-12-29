<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;

/**
 * A failed authentication, for callers that prefer exceptions to results:
 * each FailureReason has its own final class, and a `catch` of this one
 * takes them all.
 *
 * ARFA 1.3 P5 (Continuous Observability): the code is the reason's stable
 * package code (8410–8429), and the message is the fixed text of the reason,
 * {@see clientMessage()}. The internal detail for logs is `$diagnostic`: no
 * caller value reaches the message (Specification 4.8.1 §8.4, E-047;
 * ADR-014).
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * reason (ADR-015). The pipeline itself returns
 * {@see \KaririCode\Authenticator\Core\Result\AuthenticationResult};
 * {@see \KaririCode\Authenticator\Core\Result\AuthenticationResult::requireIdentity()}
 * throws the class of the reason.
 *
 * Preconditions: `$diagnostic` holds internal detail and must not reach
 * clients.
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Enum\FailureReason;
 * use KaririCode\Authenticator\Exception\AuthenticationException;
 *
 * $validator = new JwtValidator(['default' => random_bytes(32)],
 *     new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
 * $verdict = $validator->validate(new BearerToken('not.a.jwt'));
 *
 * try {
 *     AuthenticationResult::failure($verdict->reason, $verdict->detail)->requireIdentity();
 * } catch (AuthenticationException $refused) {
 *     assert($refused->reason === FailureReason::MalformedCredential);
 *     assert($refused->getCode() === 8411 && $refused->httpStatusCode() === 401);
 * }
 * assert(isset($refused));
 * ```
 *
 * Each class implements the family of its reason: Unauthenticated, an edge
 * answers 401 with a challenge and gRPC UNAUTHENTICATED, or Runtime for
 * AuthenticationUnavailableException, 503 and UNAVAILABLE (ADR-013,
 * ADR-014).
 *
 * References: ADR-009, ADR-013, ADR-015; Spec v4.3.3 §8.4; KaririCode
 * Specification ADR-001.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
abstract class AuthenticationException extends AuthenticatorException
{
    /** The internal detail of the failure, for logs; never part of the message. */
    public protected(set) string $diagnostic = '';

    protected function __construct(
        public readonly FailureReason $reason,
        string $diagnostic,
        ?\Throwable $previous,
    ) {
        parent::__construct(message: $reason->clientMessage(), code: $reason->errorCode(), previous: $previous);
        $this->diagnostic = DiagnosticText::text($diagnostic);
    }

    /**
     * The failure of a reason, with the internal detail for logs: the class
     * of the reason, built here because the reason is known only at run time.
     */
    public static function forFailure(FailureReason $failure, string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return match ($failure) {
            FailureReason::MissingCredential => MissingCredentialException::detected($diagnostic, $previous),
            FailureReason::MalformedCredential => MalformedCredentialException::detected($diagnostic, $previous),
            FailureReason::InvalidSignature => InvalidSignatureException::detected($diagnostic, $previous),
            FailureReason::Expired => ExpiredCredentialException::detected($diagnostic, $previous),
            FailureReason::NotYetValid => CredentialNotYetValidException::detected($diagnostic, $previous),
            FailureReason::InvalidIssuer => InvalidIssuerException::detected($diagnostic, $previous),
            FailureReason::InvalidAudience => InvalidAudienceException::detected($diagnostic, $previous),
            FailureReason::ReplayDetected => ReplayDetectedException::detected($diagnostic, $previous),
            FailureReason::InvalidApiKey => InvalidApiKeyException::detected($diagnostic, $previous),
            FailureReason::InvalidCredentials => InvalidCredentialsException::detected($diagnostic, $previous),
            FailureReason::CertificateRejected => CertificateRejectedException::detected($diagnostic, $previous),
            FailureReason::UnsupportedAlgorithm => UnsupportedTokenAlgorithmException::detected($diagnostic, $previous),
            FailureReason::UnknownKeyId => UnknownKeyIdException::detected($diagnostic, $previous),
            FailureReason::SubjectNotFound => SubjectNotFoundException::detected($diagnostic, $previous),
            FailureReason::InternalError => AuthenticationUnavailableException::detected($diagnostic, $previous),
            FailureReason::InvalidTokenType => InvalidTokenTypeException::detected($diagnostic, $previous),
            FailureReason::Revoked => RevokedCredentialException::detected($diagnostic, $previous),
        };
    }

    public function clientMessage(): string
    {
        return $this->reason->clientMessage();
    }

    public function httpStatusCode(): int
    {
        return $this->reason->httpStatusCode();
    }
}
