<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A JWT validator built without a signing key.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised when the validator is
 * built, never during a login.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Configuration; code 8400 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\NoSigningKeysException;
 *
 * try {
 *     new JwtValidator(keys: []);
 * } catch (NoSigningKeysException $refused) {
 *     assert($refused->getCode() === 8400);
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
final class NoSigningKeysException extends ConfigurationException implements Configuration
{
    public const int CODE = 8400;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function forValidator(): self
    {
        return new self('JwtValidator needs at least one signing key');
    }
}
