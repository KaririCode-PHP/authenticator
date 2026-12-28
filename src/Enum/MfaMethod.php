<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Enum;

/**
 * The kinds of second factor the login layer can challenge for.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a closed set; providers for
 * SMS, e-mail and WebAuthn are the application's, behind the MfaProvider
 * contract.
 *
 * Spec v4.3.3: pure enum.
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
 * use KaririCode\Authenticator\Enum\MfaMethod;
 *
 * assert(MfaMethod::Sms->isOutOfBand());   // the code travels through another channel
 * assert(!MfaMethod::Sms->requiresEnrollment());
 * assert(MfaMethod::Totp->requiresEnrollment());
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3 (authenticator types).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
enum MfaMethod
{
    /** Time-based one-time password from an authenticator app (RFC 6238). */
    case Totp;

    /** One-time code sent by SMS. */
    case Sms;

    /** One-time code sent by e-mail. */
    case Email;

    /** Single-use recovery codes generated at enrolment. */
    case BackupCode;

    /** A WebAuthn authenticator: a security key or a passkey. */
    case WebAuthn;

    /** Whether the code reaches the user through a channel the application sends on. */
    public function isOutOfBand(): bool
    {
        return $this === self::Sms || $this === self::Email;
    }

    /** Whether the method keeps a secret that an enrolment step creates. */
    public function requiresEnrollment(): bool
    {
        return !$this->isOutOfBand();
    }
}
