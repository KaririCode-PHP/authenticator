<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A JWT algorithm outside those the package can verify or sign.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The algorithm and the supported list are `$algorithm` and `$supported`.
 * Family Configuration; code 8402 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
 *
 * try {
 *     new JwtValidationPolicy(allowedAlgorithms: ['none']);
 * } catch (UnsupportedSigningAlgorithmException $refused) {
 *     assert($refused->getCode() === 8402);
 *     assert($refused->algorithm === 'none' && in_array('RS256', $refused->supported, true));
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
final class UnsupportedSigningAlgorithmException extends ConfigurationException implements Configuration
{
    public const int CODE = 8402;

    /** The algorithm the failure concerns. */
    public private(set) string $algorithm = '';

    /**
     * The algorithms the component supports, when the rejected algorithm is not one of them.
     *
     * @var list<string>
     */
    public private(set) array $supported = [];

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    /**
     * @param list<string> $supported
     */
    public static function named(string $algorithm, array $supported): self
    {
        $unsupported = new self(
            sprintf('The JWT algorithm is not supported; supported: %s', implode(', ', $supported)),
        );
        $unsupported->algorithm = $algorithm;
        $unsupported->supported = $supported;

        return $unsupported;
    }
}
