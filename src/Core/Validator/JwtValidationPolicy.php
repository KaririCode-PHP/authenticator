<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Exception\EmptyAlgorithmAllowlistException;
use KaririCode\Authenticator\Exception\InvalidClockSkewException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;

/**
 * What a JWT must satisfy besides a valid signature.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated once at
 * construction, immutable afterwards.
 *
 * Spec v4.3.3: Value Object used as a Parameter Object (Spec v4.3.3 §13:
 * more than four parameters become a parameter object). Construct it
 * with named arguments. Invalid combinations fail fast with the
 * configuration failure of their rule, such as
 * {@see EmptyAlgorithmAllowlistException} or {@see InvalidClockSkewException}.
 *
 * | Field               | Default     | Standard
 * |
 * |---------------------|-------------|-----------------------------------------|
 * | `allowedAlgorithms` | `['RS256']` | RFC 8725 §3.1, ASVS 5.0 9.1.2
 * |
 * | `issuer`            | not checked | RFC 8725 §3.8
 * |
 * | `audiences`         | not checked | RFC 8725 §3.9, ASVS 5.0 9.2.3
 * |
 * | `clockSkew`         | 30 s (≤300) | RFC 7519 §4.1.4 ("a few minutes")
 * |
 * | `requireExpiration` | true        | ASVS 5.0 9.2.1
 * |
 * | `tokenType`         | not checked | RFC 8725 §3.11, ASVS 5.0 9.2.2
 * |
 *
 * Preconditions: build it with named arguments; invalid combinations throw
 * the configuration failure of their rule.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 *
 * $policy = new JwtValidationPolicy(
 *     allowedAlgorithms: ['ES256'],
 *     issuer: 'https://auth.example.com',
 *     audiences: ['orders-api'],
 *     tokenType: 'at+jwt',
 * );
 *
 * assert($policy->acceptsType('application/at+jwt'));
 * assert(!$policy->acceptsType('refresh+jwt'));
 * ```
 *
 * References: ADR-005; RFC 8725; OWASP ASVS 5.0 V9.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725
 *
 * @api
 */
final readonly class JwtValidationPolicy
{
    /** Algorithms this package can verify; "none" is deliberately absent. */
    public const array SUPPORTED_ALGORITHMS = [
        'HS256', 'HS384', 'HS512',
        'RS256', 'RS384', 'RS512',
        'ES256', 'ES384', 'ES512',
    ];

    public const int MAX_CLOCK_SKEW = 300;

    /**
     * @param list<string> $allowedAlgorithms Accepted "alg" values
     * @param string|null  $issuer            Required "iss"; null disables the check
     * @param list<string> $audiences         Accepted "aud" values; empty disables the check
     * @param int          $clockSkew         Leeway in seconds for exp/nbf (0–300)
     * @param bool         $requireExpiration Reject tokens without "exp"
     * @param string|null  $tokenType         Required "typ" (e.g. "at+jwt", RFC 9068);
     *                                        compared case-insensitively, "application/" optional
     *
     * @throws EmptyAlgorithmAllowlistException      when the allowlist is empty
     * @throws UnsupportedSigningAlgorithmException when an algorithm is not one the package verifies
     * @throws InvalidClockSkewException             when the skew is outside 0 to MAX_CLOCK_SKEW seconds
     */
    public function __construct(
        public array $allowedAlgorithms = ['RS256'],
        public ?string $issuer = null,
        public array $audiences = [],
        public int $clockSkew = 30,
        public bool $requireExpiration = true,
        public ?string $tokenType = null,
    ) {
        if ($allowedAlgorithms === []) {
            throw EmptyAlgorithmAllowlistException::given();
        }

        $unsupported = array_values(array_diff($allowedAlgorithms, self::SUPPORTED_ALGORITHMS))[0] ?? null;
        if ($unsupported !== null) {
            throw UnsupportedSigningAlgorithmException::named($unsupported, self::SUPPORTED_ALGORITHMS);
        }

        if ($clockSkew < 0 || $clockSkew > self::MAX_CLOCK_SKEW) {
            throw InvalidClockSkewException::outOfRange(self::MAX_CLOCK_SKEW);
        }
    }

    /**
     * Whether a key can be an HMAC secret. PEM text, and a file:// path from
     * which OpenSSL reads a key, are none, whether or not the file is there
     * (ADR-017).
     */
    public static function isHmacSecret(#[\SensitiveParameter] string $key): bool
    {
        return !str_contains($key, '-----BEGIN') && !str_starts_with($key, 'file://');
    }

    /** Whether a typ header value names the expected token type. */
    public function acceptsType(mixed $typ): bool
    {
        if ($this->tokenType === null) {
            return true;
        }

        return is_string($typ) && self::mediaType($typ) === self::mediaType($this->tokenType);
    }

    /** RFC 7515 §4.1.9: "application/" may be omitted; comparison is case-insensitive. */
    private static function mediaType(string $type): string
    {
        $type = strtolower($type);

        return str_starts_with($type, 'application/') ? substr($type, 12) : $type;
    }
}
