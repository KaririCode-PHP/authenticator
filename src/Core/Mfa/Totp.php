<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

/**
 * HOTP and TOTP codes, the way authenticator apps compute them: HMAC-SHA-1,
 * six digits, 30-second steps.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): pure functions of the key,
 * the counter and the instant.
 *
 * Spec v4.3.3: final class with static functions and no state. The counter
 * is packed as eight bytes and the HMAC truncated dynamically (RFC 4226
 * §5.3); a TOTP step is floor(t / 30) (RFC 6238 §4.2). match() compares in
 * constant time and tries every step of the window, whatever it finds.
 *
 * Preconditions: the key holds raw bytes (Base32-decoded); digits 6 to 8.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Mfa\Totp;
 *
 * $key = '12345678901234567890';
 *
 * assert(Totp::hotp($key, 1) === '287082');   // RFC 4226 appendix D
 * assert(Totp::at($key, unixTime: 59) === '287082');
 * assert(Totp::match($key, '287082', unixTime: 61, window: 1) === 1);
 * ```
 *
 * References: ADR-012; RFC 4226 §5.3; RFC 6238 §4, §5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238#section-4
 *
 * @api
 */
final class Totp
{
    public const int STEP_SECONDS = 30;
    public const int DIGITS = 6;

    public static function hotp(#[\SensitiveParameter] string $key, int $counter, int $digits = self::DIGITS): string
    {
        $hash = hash_hmac('sha1', pack('J', $counter), $key, true);
        $offset = ord($hash[19]) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | (ord($hash[$offset + 1]) << 16)
            | (ord($hash[$offset + 2]) << 8)
            | ord($hash[$offset + 3]);

        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    /** The TOTP code of the step that contains $unixTime. */
    public static function at(#[\SensitiveParameter] string $key, int $unixTime, int $digits = self::DIGITS): string
    {
        return self::hotp(key: $key, counter: intdiv($unixTime, self::STEP_SECONDS), digits: $digits);
    }

    /** The step whose code is $code, within $window steps of $unixTime's, or null. */
    public static function match(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $code, int $unixTime, int $window): ?int
    {
        $current = intdiv($unixTime, self::STEP_SECONDS);
        $matched = null;
        for ($step = $current - $window; $step <= $current + $window; ++$step) {
            if (hash_equals(self::hotp(key: $key, counter: $step, digits: strlen($code)), $code)) {
                $matched ??= $step;
            }
        }

        return $matched;
    }

    /** The otpauth URI an authenticator app reads from a QR code. */
    public static function provisioningUri(#[\SensitiveParameter] string $base32Secret, string $account, string $issuer): string
    {
        $query = http_build_query(
            ['secret' => $base32Secret, 'issuer' => $issuer, 'algorithm' => 'SHA1', 'digits' => self::DIGITS, 'period' => self::STEP_SECONDS],
            encoding_type: PHP_QUERY_RFC3986,
        );

        return 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($account) . '?' . $query;
    }
}
