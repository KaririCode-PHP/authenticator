<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused because repeated failures locked the account for a while.
 *
 * ARFA 1.3 P5 (Continuous Observability): the unlock instant travels with it
 * as `$lockedUntil`.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * An edge answers it like any refused login, so a lock does not tell a caller
 * that the account exists.
 * Family Unauthenticated; code 8810 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $orchestrator->login($credentials, $context);
 *     $result->failure; // AccountTemporarilyLockedException 8810 after five failed attempts;
 *                      // $result->failure->lockedUntil is when the lock ends
 *
 * References: ADR-012, ADR-013, ADR-015; NIST SP 800-63B-4 §3.2.2 (rate
 * limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final class AccountTemporarilyLockedException extends AccountLockedException implements Unauthenticated
{
    public const int CODE = 8810;

    private function __construct(string $message, \DateTimeImmutable $lockedUntil)
    {
        parent::__construct($message, self::CODE);
        $this->lockedUntil = $lockedUntil;
    }

    public static function until(\DateTimeImmutable $until): self
    {
        return new self(
            message: sprintf('The account is locked until %s', $until->format(\DateTimeInterface::ATOM)),
            lockedUntil: $until,
        );
    }
}
