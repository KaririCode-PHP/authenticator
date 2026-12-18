<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A second-factor check that did not pass: a category with one final class
 * per cause.
 *
 * ARFA 1.3 P5 (Continuous Observability): a wrong code and a missing
 * enrolment have separate classes and codes; the second is a system state,
 * not the fault of the user. Too many wrong codes lock the second factor
 * (AccountTemporarilyLockedException).
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8860–8869; each implements Unauthenticated (ADR-013).
 *
 * Preconditions: messages never contain the submitted code.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result->failure?->getCode(); // 8860 for a wrong or replayed code
 *
 * References: ADR-012, ADR-013, ADR-015; RFC 6238; OWASP Multifactor
 * Authentication Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
 *
 * @api
 */
abstract class MfaFailedException extends AuthenticatorException
{
    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
