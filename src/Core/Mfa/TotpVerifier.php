<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use Psr\Clock\ClockInterface;

/**
 * Checks a TOTP code against a secret and lets each code pass only once.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the counters and the clock are
 * injected; the enrolment and the login share one verifier, so a code used
 * to confirm an enrolment cannot be replayed at login.
 *
 * Spec v4.3.3: final service. A code is six digits, matched in the current
 * step and, by default, one step either side of it for clock drift (RFC
 * 6238 §5.2); `driftSteps: 0` holds a code to its own 30-second step, the
 * lifetime OWASP ASVS 5.0 6.5.5 sets for TOTP. The step a code matched is
 * claimed for the subject beyond the window, so the same code fails the
 * second time.
 *
 * Preconditions: secrets are Base32 with at least 128 bits (RFC 4226 R6);
 * the drift is 0 or 1 step.
 *
 * Thread-safety: immutable; the counters carry the concurrency.
 *
 * Side effects: a passing code writes a counter.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\Totp;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class () implements ClockInterface {
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('2026-12-01 12:00:00 UTC');
 *     }
 * };
 * $key = '12345678901234567890';
 * $verifier = new TotpVerifier(new InMemoryCounterStore(), $clock, driftSteps: 0);
 * $code = Totp::at($key, $clock->now()->getTimestamp());
 *
 * assert($verifier->verify('u-42', Base32::encode($key), $code));
 * assert(!$verifier->verify('u-42', Base32::encode($key), $code));   // already used
 * ```
 *
 * References: ADR-012; RFC 4226 §4 (R6); RFC 6238 §5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238#section-5.2
 *
 * @api
 */
final readonly class TotpVerifier
{
    public const int MIN_SECRET_BYTES = 16;

    /** Four steps: a code stays acceptable for at most the three steps of the widest window, plus one step of margin. */
    private const int CLAIM_SECONDS = 120;

    /**
     * @param int $driftSteps Steps accepted either side of the current one: 1 (RFC 6238 §5.2) or 0 (ASVS 5.0 6.5.5)
     *
     * @throws InvalidPolicyException for any other drift
     */
    public function __construct(
        private CounterStore $counters,
        private ?ClockInterface $clock = null,
        private int $driftSteps = 1,
    ) {
        if ($driftSteps !== 0 && $driftSteps !== 1) {
            throw InvalidPolicyException::outsideRange(policy: 'TotpVerifier', setting: 'drift (steps)', minimum: 0, maximum: 1);
        }
    }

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

        $step = Totp::match(key: $key, code: $code, unixTime: ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp(), window: $this->driftSteps);

        return $step !== null
            && $this->counters->increment(key: 'auth.totp.used.' . hash('sha256', $subject) . '.' . $step, by: 1, ttlSeconds: self::CLAIM_SECONDS) === 1;
    }
}
