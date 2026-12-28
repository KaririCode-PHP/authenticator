<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

/**
 * Reads typed values out of claims a validator already verified.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): pure functions over an
 * array.
 *
 * Spec v4.3.3: final class with static functions and no state. A claim of
 * another type reads as empty, so a caller that requires it refuses the
 * token instead of coercing it.
 *
 * Preconditions: the claims passed the signature and registered-claim checks.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Token\ClaimReader;
 *
 * $claims = ['sub' => 'u-42', 'exp' => 1_796_212_800, 'roles' => ['billing']];
 *
 * assert(ClaimReader::string($claims, 'sub') === 'u-42');
 * assert(ClaimReader::integer($claims, 'exp') === 1_796_212_800);
 * assert(ClaimReader::string($claims, 'roles') === '');   // not a string
 * ```
 *
 * References: ADR-012; RFC 7519 §4.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1
 *
 * @api
 */
final class ClaimReader
{
    /**
     * @param array<string, mixed> $claims
     */
    public static function string(array $claims, string $name): string
    {
        return self::text($claims[$name] ?? null);
    }

    /**
     * @param array<string, mixed> $claims
     */
    public static function integer(array $claims, string $name): int
    {
        return self::number($claims[$name] ?? null);
    }

    private static function text(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    private static function number(mixed $value): int
    {
        return is_int($value) ? $value : 0;
    }
}
