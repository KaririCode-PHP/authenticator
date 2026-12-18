<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A single-use token presented a second time.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8417, the stable code of
 * FailureReason::ReplayDetected; the message is its fixed client text, and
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
 *     throw ReplayDetectedException::forToken($jti);
 *
 * References: ADR-009, ADR-013, ADR-015; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class ReplayDetectedException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8417;

    /** The jti of the replayed token, when the validator knows it. */
    public private(set) ?string $tokenId = null;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::ReplayDetected, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }

    public static function forToken(string $jti): self
    {
        $replayed = new self('', null);
        $replayed->tokenId = $jti;

        return $replayed;
    }
}
