<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Result;

use KaririCode\Authenticator\Core\Identity\AnonymousIdentity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\DiagnosticText;
use KaririCode\Contract\Security\Identity as IdentityContract;

/**
 * The authentication decision for one request.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): created by the pipeline
 * through named constructors and never modified. ARFA 1.3 P5: reason,
 * scheme and detail make every decision observable.
 *
 * Spec v4.3.3: Value Object (`final readonly`). The identity is never null:
 * failures carry an {@see AnonymousIdentity}, so handlers need no null
 * checks. `scheme` is the scheme of the credential that was presented
 * (null when none was), and is what adapters use to pick the challenge
 * they send back (RFC 9110 §11.6.1).
 *
 * Preconditions: identity is never null — anonymous on failure; detail is
 * internal.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none; requireIdentity() throws on failure.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Enum\FailureReason;
 * use KaririCode\Authenticator\Exception\AuthenticationException;
 *
 * $result = AuthenticationResult::failure(FailureReason::Expired, 'exp is in the past');
 *
 * try {
 *     $result->requireIdentity();
 * } catch (AuthenticationException $exception) {
 *     $refused = $exception;
 * }
 *
 * assert(isset($refused));
 * assert(!$result->authenticated && $result->identity->isAnonymous());
 * ```
 *
 * References: ADR-001; RFC 9110 §11.6.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11.6.1
 *
 * @api
 */
final readonly class AuthenticationResult
{
    public bool $authenticated;

    private function __construct(
        public IdentityContract $identity,
        public ?FailureReason $reason = null,
        public string $detail = '',
        public ?AuthenticationScheme $scheme = null,
    ) {
        $this->authenticated = $reason === null && !$identity->isAnonymous();
    }

    // ── Named Constructors ───────────────────────────────────────────────

    public static function success(IdentityContract $identity, ?AuthenticationScheme $scheme = null): self
    {
        return new self(identity: $identity, scheme: $scheme);
    }

    /**
     * @param string                    $detail Internal diagnostic for logs, never for clients; control and
     *                                          bidirectional characters are escaped (CWE-117)
     * @param AuthenticationScheme|null $scheme Scheme of the rejected credential, if one was presented
     */
    public static function failure(
        FailureReason $reason,
        string $detail = '',
        ?AuthenticationScheme $scheme = null,
    ): self {
        return new self(identity: new AnonymousIdentity(), reason: $reason, detail: DiagnosticText::text($detail), scheme: $scheme);
    }

    /** Unauthenticated but not rejected — for code paths that allow anonymous access. */
    public static function anonymous(): self
    {
        return new self(identity: new AnonymousIdentity());
    }

    // ── Queries ──────────────────────────────────────────────────────────

    /**
     * The authenticated identity.
     *
     * @throws AuthenticationException carrying the failure reason (8410–8429)
     *                                 when the request was not authenticated
     */
    public function requireIdentity(): IdentityContract
    {
        if ($this->authenticated) {
            return $this->identity;
        }

        throw AuthenticationException::forFailure($this->reason ?? FailureReason::MissingCredential, $this->detail);
    }
}
