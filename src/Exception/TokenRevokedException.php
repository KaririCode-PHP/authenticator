<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A token the login layer issued that was revoked before its expiry.
 *
 * ARFA 1.3 P5 (Continuous Observability): a reused refresh token has its
 * own code, because it signals token theft and deserves an alert; other
 * revocations reach the caller as the verification layer's
 * FailureReason::Revoked.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8830–8839.
 *
 * Preconditions: messages never contain token identifiers (CWE-532).
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result->failure?->getCode(); // 8834: a retired refresh token came back
 *
 * Family Unauthenticated (ADR-013).
 *
 * References: ADR-006 (refresh families), ADR-008 (revocation at the edge), ADR-013,
 * ADR-012; RFC 9700 §4.14.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * @api
 */
final class TokenRevokedException extends AuthenticatorException implements Unauthenticated
{
    public const int REFRESH_REUSE = 8834;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function refreshReuse(): self
    {
        return new self('A retired refresh token came back; its family is revoked', self::REFRESH_REUSE);
    }
}
