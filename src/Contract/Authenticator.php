<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\AuthenticationResult;

/**
 * Turns a protocol request into an authentication decision.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): implementations compose
 * extract(source) → validate(credential) → resolve(claims, scheme).
 * ARFA 1.3 P4 (Protocol Agnosticism): the source is whatever the
 * protocol provides; extractors decide whether they understand it.
 *
 * Spec v4.3.3: Contract. Expected failures are returned, never thrown
 * (Spec v4.3.3 §8): implementations must fail closed and report
 * internal errors as {@see
 * \KaririCode\Authenticator\Enum\FailureReason::InternalError}.
 *
 * Preconditions: the source is the protocol's request object; sources nobody
 * understands yield MissingCredential.
 *
 * Thread-safety: implementations should be immutable services.
 *
 * Side effects: implementation-defined; the bundled ones write only through
 * injected collaborators.
 *
 * Example:
 *
 *     $result = $authenticator->authenticate($psrRequest);
 *     if ($result->authenticated) {
 *         $result->identity->subject;
 *     }
 *
 * References: ADR-001; RFC 9110 §11.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11
 *
 * @api
 */
interface Authenticator
{
    /**
     * @param mixed $source PSR-7 ServerRequestInterface, gRPC request
     *                      (object with a `metadata` property) or the
     *                      WebSocket handshake header array
     */
    public function authenticate(mixed $source): AuthenticationResult;
}
