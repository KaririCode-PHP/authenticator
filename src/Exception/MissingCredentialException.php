<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A request that carries no credential the pipeline can read.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8410, the stable code of
 * FailureReason::MissingCredential; the message is its fixed client text, and
 * the internal detail for logs is `$diagnostic`.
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
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Exception\MissingCredentialException;
 *
 * try {
 *     AuthenticationResult::anonymous()->requireIdentity();   // a route that needs a caller
 * } catch (MissingCredentialException $refused) {
 *     assert($refused->getCode() === 8410);
 *     assert($refused->getMessage() === 'Authentication required');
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
final class MissingCredentialException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8410;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::MissingCredential, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }
}
