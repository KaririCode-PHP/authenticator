<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A failed authentication, for callers that prefer exceptions to results.
 *
 * ARFA 1.3 P5 (Continuous Observability): the code is the reason's stable
 * package code (8410–8429), the message is the internal detail for logs;
 * {@see clientMessage()} is the only text meant for clients.
 *
 * Spec v4.3.3: final exception with semantic factories. The pipeline itself
 * returns {@see \KaririCode\Authenticator\Core\Result\AuthenticationResult};
 * this exception is raised by
 * {@see
 * \KaririCode\Authenticator\Core\Result\AuthenticationResult::requireIdentity()}.
 *
 * Preconditions: the code is the reason's (8410–8429); the message may hold
 * internal detail and must not reach clients — use clientMessage().
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     try {
 *         $identity = $pipeline->authenticate($request)->requireIdentity();
 *     } catch (AuthenticationException $e) {
 *         $e->reason;            // FailureReason::Expired
 *         $e->getCode();         // 8413
 *         $e->httpStatusCode();  // 401
 *     }
 *
 * Family Unauthenticated (kariricode/contract 2.14): an edge answers 401
 * with a challenge, gRPC UNAUTHENTICATED (ADR-013).
 *
 * References: ADR-009, ADR-013; Spec v4.3.3 §8.4; KaririCode Specification
 * ADR-001.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class AuthenticationException extends AuthenticatorException implements Unauthenticated
{
    public function __construct(
        public readonly FailureReason $reason,
        string $internalDetail = '',
        ?\Throwable $previous = null,
    ) {
        parent::__construct(
            message: $internalDetail !== '' ? $internalDetail : $reason->clientMessage(),
            code: $reason->errorCode(),
            previous: $previous,
        );
    }

    // ── Static Factories ─────────────────────────────────────────────────

    public static function missingCredential(): self
    {
        return new self(FailureReason::MissingCredential);
    }

    public static function expired(string $detail = ''): self
    {
        return new self(FailureReason::Expired, $detail);
    }

    public static function invalidSignature(): self
    {
        return new self(FailureReason::InvalidSignature);
    }

    public static function replayDetected(string $jti): self
    {
        return new self(FailureReason::ReplayDetected, "Replayed JTI: {$jti}");
    }

    public static function unsupportedAlgorithm(string $alg): self
    {
        return new self(FailureReason::UnsupportedAlgorithm, "Algorithm: {$alg}");
    }

    public static function invalidApiKey(): self
    {
        return new self(FailureReason::InvalidApiKey);
    }

    public static function fromReason(FailureReason $reason, string $detail = ''): self
    {
        return new self($reason, $detail);
    }

    // ── Presentation ─────────────────────────────────────────────────────

    /** Client-safe, intentionally vague message. */
    public function clientMessage(): string
    {
        return $this->reason->clientMessage();
    }

    public function httpStatusCode(): int
    {
        return $this->reason->httpStatusCode();
    }
}
