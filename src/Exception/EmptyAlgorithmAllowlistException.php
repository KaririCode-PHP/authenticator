<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A JWT validator whose algorithm allowlist is empty.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Configuration; code 8403 (`CODE`).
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
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 * use KaririCode\Authenticator\Exception\EmptyAlgorithmAllowlistException;
 *
 * try {
 *     new JwtValidationPolicy(allowedAlgorithms: []);
 * } catch (EmptyAlgorithmAllowlistException $refused) {
 *     assert($refused->getCode() === 8403);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 8725 §3.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725#section-3.1
 *
 * @api
 */
final class EmptyAlgorithmAllowlistException extends ConfigurationException implements Configuration
{
    public const int CODE = 8403;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function given(): self
    {
        return new self('The JWT algorithm allowlist must not be empty');
    }
}
