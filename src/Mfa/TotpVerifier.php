<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Mfa;

use KaririCode\Authenticator\Contract\CounterStore;
use Psr\Clock\ClockInterface;

/**
 * Checks a TOTP code against a secret and lets each code pass only once.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the counters and the clock are
 * injected; the enrolment and the login share one verifier, so a code used
 * to confirm an enrolment cannot be replayed at login.
 *
 * Spec v4.3.3: final service. A code is six digits, matched within one step
 * either side of the current one; the step it matched is claimed for the
 * subject for the whole window, so the same code fails the second time
 * (RFC 6238 §5.2).
 *
 * Preconditions: secrets are Base32 with at least 128 bits (RFC 4226 R6).
 *
 * Thread-safety: immutable; the counters carry the concurrency.
 *
 * Side effects: a passing code writes a counter.
 *
 * Example:
 *
 *     $verifier->verify('u-42', $base32Secret, '287082'); // true once
 *
 * References: ADR-012; RFC 4226 §4 (R6); RFC 6238 §5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238#section-5.2
 */
final readonly class TotpVerifier
{
    public const int MIN_SECRET_BYTES = 16;
    private const int WINDOW = 1;

    /** Four steps: a code stays acceptable for the three steps of the window, plus one step of margin. */
    private const int CLAIM_SECONDS = 120;

    public function __construct(
        private CounterStore $counters,
        private ?ClockInterface $clock = null,
    ) {}

    /** Whether the secret decodes to at least 128 bits. */
    public static function isUsableSecret(#[\SensitiveParameter] string $base32Secret): bool
    {
        return strlen(Base32::decode($base32Secret) ?? '') >= self::MIN_SECRET_BYTES;
    }

    public function verify(string $subject, #[\SensitiveParameter] string $base32Secret, #[\SensitiveParameter] string $code): bool
    {
        $key = Base32::decode($base32Secret) ?? '';
        if (strlen($key) < self::MIN_SECRET_BYTES || preg_match('/\A\d{6}\z/', $code) !== 1) {
            return false;
        }

        $step = Totp::match($key, $code, ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp(), self::WINDOW);

        return $step !== null
            && $this->counters->increment('auth.totp.used.' . hash('sha256', $subject) . '.' . $step, 1, self::CLAIM_SECONDS) === 1;
    }
}
