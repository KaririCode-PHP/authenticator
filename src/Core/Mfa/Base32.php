<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

/**
 * The Base32 alphabet of RFC 4648 §6, in which authenticator apps exchange
 * TOTP secrets.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): pure functions.
 *
 * Spec v4.3.3: final class with static functions and no state. Encoding
 * omits the padding, as otpauth URIs do; decoding accepts lower case and
 * padding and returns null for any character outside the alphabet, so a
 * corrupt secret is refused instead of half-decoded.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 *
 * assert(Base32::encode('foobar') === 'MZXW6YTBOI');
 * assert(Base32::decode('mzxw6ytboi=') === 'foobar');
 * assert(Base32::decode('MZ1W') === null);   // "1" is not in the alphabet
 * ```
 *
 * References: ADR-012; RFC 4648 §6.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4648#section-6
 *
 * @api
 */
final class Base32
{
    private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function encode(string $bytes): string
    {
        $bits = '';
        foreach (str_split($bytes) as $byte) {
            $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
        }

        $encoded = '';
        foreach (str_split($bits, 5) as $chunk) {
            $encoded .= self::ALPHABET[(int) bindec(str_pad($chunk, 5, '0'))];
        }

        return $encoded;
    }

    public static function decode(string $encoded): ?string
    {
        $bits = '';
        foreach (str_split(strtoupper(rtrim($encoded, '='))) as $character) {
            $position = strpos(self::ALPHABET, $character);
            if ($position === false) {
                return null;
            }

            $bits .= str_pad(decbin($position), 5, '0', STR_PAD_LEFT);
        }

        $bytes = '';
        foreach (str_split($bits, 8) as $byte) {
            $bytes .= strlen($byte) === 8 ? chr((int) bindec($byte)) : '';
        }

        return $bytes;
    }
}
