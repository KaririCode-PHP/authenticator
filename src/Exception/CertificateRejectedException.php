<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A client certificate the validator rejects.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8420, the stable code of
 * FailureReason::CertificateRejected; the message is its fixed client text,
 * and the internal detail for logs is `$diagnostic`.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure
 * (ADR-015). Family Unauthenticated: an edge answers 401 with a challenge and
 * gRPC UNAUTHENTICATED (ADR-013, ADR-014).
 *
 * Preconditions: `$diagnostic` holds internal detail and must not reach
 * clients.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Core\Validator\ClientCertValidator;
 * use KaririCode\Authenticator\Exception\CertificateRejectedException;
 *
 * $validator = new ClientCertValidator(allowedDns: ['CN=billing,O=Acme']);
 * $verdict = $validator->validate(new ClientCertCredential('CN=unknown,O=Acme'));
 *
 * try {
 *     AuthenticationResult::failure($verdict->reason, $verdict->detail)->requireIdentity();
 * } catch (CertificateRejectedException $refused) {
 *     assert($refused->getCode() === 8420);
 *     assert($refused->diagnostic === 'Subject DN not allowed');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-009, ADR-013, ADR-015; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class CertificateRejectedException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8420;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::CertificateRejected, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }
}
