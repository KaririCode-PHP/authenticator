<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A clock skew outside 0 seconds to the maximum of the JWT validation
 * policy.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never repeats the rejected value.
 * Family Configuration; code 8404 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\InvalidClockSkewException;
 *
 * try {
 *     new JwtValidationPolicy(clockSkew: 900);
 * } catch (InvalidClockSkewException $refused) {
 *     assert($refused->getCode() === 8404);
 *     assert($refused->maximum === 300);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 7519 §4.1.4.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4
 *
 * @api
 */
final class InvalidClockSkewException extends ConfigurationException implements Configuration
{
    public const int CODE = 8404;

    /** The least clock skew the policy accepts, in seconds. */
    public private(set) int $minimum = 0;

    /** The greatest clock skew the policy accepts, in seconds. */
    public private(set) int $maximum = 0;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function outOfRange(int $maximum): self
    {
        $invalid = new self(sprintf('Clock skew must be between 0 and %d seconds', $maximum));
        $invalid->maximum = $maximum;

        return $invalid;
    }
}
