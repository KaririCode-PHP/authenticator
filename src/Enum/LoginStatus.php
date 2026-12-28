<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * Where a login attempt stands after the login layer looked at it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a status is a closed set of
 * outcomes; callers branch on it instead of on exception types.
 *
 * Spec v4.3.3: pure enum (no backing value); the login layer's counterpart
 * of the per-request {@see FailureReason} (ADR-010 rule 2 renamed it from
 * AuthenticationStatus).
 *
 * Preconditions: none.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 *
 * $status = LoginResult::mfaRequired('kmc_challenge')->status;
 *
 * $page = match ($status) {
 *     LoginStatus::Succeeded => 'dashboard',
 *     LoginStatus::MfaRequired => 'second-factor',
 *     default => 'login',
 * };
 *
 * assert($page === 'second-factor');
 * assert($status->requiresAction() && !$status->isTerminalFailure());
 * ```
 *
 * References: ADR-010 rule 2; ADR-012.
 *
 * @see https://www.php.net/manual/en/language.enumerations.basics.php
 *
 * @api
 */
enum LoginStatus
{
    /** The credentials were verified and no further factor is needed. */
    case Succeeded;

    /** The credentials were verified; a second factor must follow. */
    case MfaRequired;

    /** The credentials were refused. */
    case Failed;

    /** The account is locked after repeated failures. */
    case AccountLocked;

    /** A rate limiter refused the attempt before any credential was checked. */
    case RateLimited;

    /** The login provider failed; the attempt can be retried. */
    case ProviderUnavailable;

    public function isSuccess(): bool
    {
        return $this === self::Succeeded;
    }

    /** Whether retrying the same credentials now cannot succeed. */
    public function isTerminalFailure(): bool
    {
        return $this === self::Failed || $this === self::AccountLocked;
    }

    public function requiresAction(): bool
    {
        return $this === self::MfaRequired;
    }
}
