<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A failed authentication, for callers that prefer exceptions to results.
 *
 * ARFA 1.3 P5 (Continuous Observability): the code is the reason's stable
 * package code (8410–8429), and the message is the fixed text of the reason,
 * {@see clientMessage()}. The internal detail for logs is `$diagnostic`, and
 * the token id and the algorithm a token named are `$tokenId` and
 * `$algorithm`: no caller value reaches the message (Specification 4.8.1
 * §8.4, E-047; ADR-014).
 *
 * Spec v4.3.3: final exception with semantic factories. The pipeline itself
 * returns {@see \KaririCode\Authenticator\Core\Result\AuthenticationResult};
 * this exception is raised by
 * {@see
 * \KaririCode\Authenticator\Core\Result\AuthenticationResult::requireIdentity()}.
 *
 * Preconditions: the code is the reason's (8410–8429); `$diagnostic` holds
 * internal detail and must not reach clients.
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
    /** The internal detail of the failure, for logs; never part of the message. */
    public private(set) string $diagnostic = '';

    /** The jti of a replayed token. */
    public private(set) ?string $tokenId = null;

    /** The algorithm a token named outside the allowlist. */
    public private(set) ?string $algorithm = null;

    /**
     * @deprecated 6.1.0 Private in 7.0.0: build it through its named constructors (Specification 4.8.1 §8.4; ADR-014).
     */
    public function __construct(
        public readonly FailureReason $reason,
        string $internalDetail = '',
        ?\Throwable $previous = null,
    ) {
        parent::__construct(message: $reason->clientMessage(), code: $reason->errorCode(), previous: $previous);
        $this->diagnostic = DiagnosticText::text($internalDetail);
    }

    // ── Static Factories ─────────────────────────────────────────────────

    public static function missingCredential(): self
    {
        return new self(FailureReason::MissingCredential);
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use forFailure(FailureReason::Expired), which keeps the detail out of the message (Specification 4.8.1 §8.4; ADR-014).
     */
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
        $replayed = new self(FailureReason::ReplayDetected);
        $replayed->tokenId = $jti;

        return $replayed;
    }

    public static function unsupportedAlgorithm(string $alg): self
    {
        $unsupported = new self(FailureReason::UnsupportedAlgorithm);
        $unsupported->algorithm = $alg;

        return $unsupported;
    }

    public static function invalidApiKey(): self
    {
        return new self(FailureReason::InvalidApiKey);
    }

    /**
     * The failure of a reason, with the internal detail for logs.
     */
    public static function forFailure(FailureReason $failure, string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self(reason: $failure, internalDetail: $diagnostic, previous: $previous);
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use forFailure(), which keeps the detail out of the message (Specification 4.8.1 §8.4; ADR-014).
     */
    public static function fromReason(FailureReason $reason, string $detail = ''): self
    {
        return new self($reason, $detail);
    }

    // ── Presentation ─────────────────────────────────────────────────────

    public function clientMessage(): string
    {
        return $this->reason->clientMessage();
    }

    public function httpStatusCode(): int
    {
        return $this->reason->httpStatusCode();
    }
}
