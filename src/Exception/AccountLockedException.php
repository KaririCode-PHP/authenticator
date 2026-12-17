<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused because the account is locked after repeated failures.
 *
 * ARFA 1.3 P5 (Continuous Observability): the code tells a temporary lock
 * from a permanent one, and the unlock instant travels with it.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8810–8819.
 * Carried by a LoginResult with the AccountLocked status.
 *
 * Preconditions: $lockedUntil is null only for a permanent lock.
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
 * Family Unauthenticated (ADR-013): an edge answers it like any refused
 * login, so a lock does not tell a caller that the account exists.
 *
 * References: ADR-012, ADR-013; NIST SP 800-63B-4 §3.2.2 (rate limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final class AccountLockedException extends AuthenticatorException implements Unauthenticated
{
    public const int TEMPORARILY = 8810;
    public const int PERMANENTLY = 8811;

    private function __construct(string $message, int $code, public readonly ?\DateTimeImmutable $lockedUntil)
    {
        parent::__construct($message, $code);
    }

    public static function temporarily(\DateTimeImmutable $until): self
    {
        return new self(
            message: sprintf('The account is locked until %s', $until->format(\DateTimeInterface::ATOM)),
            code: self::TEMPORARILY,
            lockedUntil: $until,
        );
    }

    public static function permanently(): self
    {
        return new self(message: 'The account is locked until an administrator unlocks it', code: self::PERMANENTLY, lockedUntil: null);
    }
}
