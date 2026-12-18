<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A token that names an algorithm outside the allowlist.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8421, the stable code of
 * FailureReason::UnsupportedAlgorithm; the message is its fixed client text,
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
 *     throw UnsupportedTokenAlgorithmException::named($alg);
 *
 * References: ADR-009, ADR-013, ADR-015; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class UnsupportedTokenAlgorithmException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8421;

    /** The algorithm the token named, when the validator read it. */
    public private(set) ?string $algorithm = null;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::UnsupportedAlgorithm, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }

    public static function named(string $algorithm): self
    {
        $unsupported = new self('', null);
        $unsupported->algorithm = $algorithm;

        return $unsupported;
    }
}
