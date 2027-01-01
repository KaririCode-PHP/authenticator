<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A signing key the configured algorithm cannot use.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised when the signer is
 * built.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The algorithm and the curve are `$algorithm` and `$curve`; the message
 * never contains key material.
 * Family Configuration; code 8883 (`CODE`).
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
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
 *
 * try {
 *     new HmacJwtSigner('short', 'HS256');
 * } catch (UnusableSigningKeyException $refused) {
 *     assert($refused->getCode() === 8883);
 *     assert($refused->algorithm === 'HS256' && $refused->minimum === 32);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 7518 §3.3.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-3.3
 *
 * @api
 */
final class UnusableSigningKeyException extends ConfigurationException implements Configuration
{
    public const int CODE = 8883;

    /** The algorithm the failure concerns. */
    public private(set) string $algorithm = '';

    /** The EC curve the algorithm of the signing key requires. */
    public private(set) ?string $curve = null;

    /** The least value the setting accepts, when its rule is a bound. */
    public private(set) ?int $minimum = null;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function secretTooShort(string $algorithm, int $minimumBytes): self
    {
        $unusable = self::unusable($algorithm, sprintf('the secret needs at least %d bytes (RFC 7518 §3.2)', $minimumBytes));
        $unusable->minimum = $minimumBytes;

        return $unusable;
    }

    public static function notASecret(string $algorithm): self
    {
        return self::unusable($algorithm, 'neither PEM text nor a file:// path is an HMAC secret');
    }

    public static function emptyKeyId(string $algorithm): self
    {
        return self::unusable($algorithm, 'the key id must not be empty');
    }

    public static function duplicateKeyId(string $algorithm): self
    {
        return self::unusable($algorithm, 'the signer and each retired key need a kid of their own');
    }

    public static function unreadablePrivateKey(string $algorithm): self
    {
        return self::unusable($algorithm, 'the private key is not a readable PEM key');
    }

    public static function rsaKeyTooWeak(string $algorithm): self
    {
        $unusable = self::unusable($algorithm, 'an RSA key of at least 2048 bits is required (RFC 7518 §3.3)');
        $unusable->minimum = 2048;

        return $unusable;
    }

    public static function wrongCurve(string $algorithm, string $curve): self
    {
        $unusable = self::unusable($algorithm, sprintf('an EC key on curve %s is required (RFC 7518 §3.4)', $curve));
        $unusable->curve = $curve;

        return $unusable;
    }

    public static function keyCannotSign(string $algorithm): self
    {
        return self::unusable($algorithm, 'OpenSSL could not sign with the key');
    }

    /** A signing key that breaks a rule this class states. */
    private static function unusable(string $algorithm, string $rule): self
    {
        $unusable = new self(sprintf('%s signing key: %s', $algorithm, $rule));
        $unusable->algorithm = $algorithm;

        return $unusable;
    }
}
