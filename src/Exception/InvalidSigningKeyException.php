<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A signing key that is an empty string.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never contains key material; the key id is `$keyId`.
 * Family Configuration; code 8401 (`CODE`).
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
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
 *
 * try {
 *     new JwtValidator(keys: ['2027-01' => '']);
 * } catch (InvalidSigningKeyException $refused) {
 *     assert($refused->getCode() === 8401);
 *     assert($refused->keyId === '2027-01');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 7515 §5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-5.2
 *
 * @api
 */
final class InvalidSigningKeyException extends ConfigurationException implements Configuration
{
    public const int CODE = 8401;

    /** The signing or API key the failure concerns. */
    public private(set) string $keyId = '';

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function empty(string $keyId): self
    {
        $invalid = new self('A signing key must be a non-empty string');
        $invalid->keyId = $keyId;

        return $invalid;
    }
}
