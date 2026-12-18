<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A login refused because the account is locked after repeated failures: a
 * category with a class for a lock that ends by itself and one for a lock an
 * administrator lifts.
 *
 * ARFA 1.3 P5 (Continuous Observability): the class tells a temporary lock
 * from a permanent one, and the unlock instant travels with it as
 * `$lockedUntil`.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8810–8819; each implements Unauthenticated, so an edge
 * answers it like any refused login and a lock does not tell a caller that
 * the account exists (ADR-013).
 *
 * Preconditions: `$lockedUntil` is null only for a permanent lock.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $failure = $result->failure;
 *     if ($failure instanceof AccountLockedException) {
 *         $failure->lockedUntil; // DateTimeImmutable, or null when permanent
 *     }
 *
 * References: ADR-012, ADR-013, ADR-015; NIST SP 800-63B-4 §3.2.2 (rate
 * limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
abstract class AccountLockedException extends AuthenticatorException
{
    /** The instant the lock ends; null for a lock an administrator lifts. */
    public protected(set) ?\DateTimeImmutable $lockedUntil = null;

    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
