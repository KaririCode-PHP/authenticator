<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused because the account stays locked until an administrator
 * unlocks it.
 *
 * ARFA 1.3 P5 (Continuous Observability): a code of its own, apart from a
 * lock that ends by itself.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * An edge answers it like any refused login, so a lock does not tell a caller
 * that the account exists.
 * Family Unauthenticated; code 8811 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 * use KaririCode\Authenticator\Exception\AccountPermanentlyLockedException;
 *
 * // an application's own lockout returns this after an administrator blocks the account
 * $result = LoginResult::accountLocked(AccountPermanentlyLockedException::untilUnlocked());
 *
 * assert($result->status === LoginStatus::AccountLocked);
 * assert($result->failure->getCode() === 8811);
 * assert($result->failure->lockedUntil === null);
 * ```
 *
 * References: ADR-012, ADR-013, ADR-015; NIST SP 800-63B-4 §3.2.2 (rate
 * limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final class AccountPermanentlyLockedException extends AccountLockedException implements Unauthenticated
{
    public const int CODE = 8811;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function untilUnlocked(): self
    {
        return new self('The account is locked until an administrator unlocks it');
    }
}
