<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * Invalid authenticator configuration, detected when the object is built.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validators and adapters
 * are immutable after construction, so every configuration error surfaces
 * once, at boot, instead of as a failed login in production.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8400–8409
 * for the verification layer and 8880–8889 for the login layer (ADR-012):
 * a value rejected at construction, or a login provider asked for and not
 * registered.
 *
 * Preconditions: raised at construction only; messages never contain secret
 * material.
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     new JwtValidator(['default' => $pem], new JwtValidationPolicy(allowedAlgorithms: ['none']));
 *     // ConfigurationException 8402: Unsupported JWT algorithm "none"
 *
 * References: Spec v4.3.3 §8.4–§8.5; RFC 8725 §3.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725#section-3.1
 *
 * @api
 */
final class ConfigurationException extends AuthenticatorException implements Configuration
{
    public const int NO_SIGNING_KEYS = 8400;
    public const int INVALID_SIGNING_KEY = 8401;
    public const int UNSUPPORTED_ALGORITHM = 8402;
    public const int EMPTY_ALGORITHM_ALLOWLIST = 8403;
    public const int INVALID_CLOCK_SKEW = 8404;
    public const int INVALID_API_KEY_ENTRY = 8405;
    public const int INVALID_USER_ENTRY = 8406;
    public const int INVALID_REALM = 8407;
    public const int PROVIDER_NOT_REGISTERED = 8880;
    public const int INVALID_POLICY = 8881;
    public const int INVALID_VALUE = 8882;
    public const int UNUSABLE_SIGNING_KEY = 8883;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    public static function noSigningKeys(): self
    {
        return new self('JwtValidator needs at least one signing key', self::NO_SIGNING_KEYS);
    }

    public static function invalidSigningKey(string $keyId): self
    {
        return new self(
            sprintf('Signing key "%s" must be a non-empty string', $keyId),
            self::INVALID_SIGNING_KEY,
        );
    }

    /**
     * @param list<string> $supported
     */
    public static function unsupportedAlgorithm(string $algorithm, array $supported): self
    {
        return new self(
            sprintf('Unsupported JWT algorithm "%s"; supported: %s', $algorithm, implode(', ', $supported)),
            self::UNSUPPORTED_ALGORITHM,
        );
    }

    public static function emptyAlgorithmAllowlist(): self
    {
        return new self('The JWT algorithm allowlist must not be empty', self::EMPTY_ALGORITHM_ALLOWLIST);
    }

    public static function invalidClockSkew(int $seconds): self
    {
        return new self(
            sprintf('Clock skew must be between 0 and 300 seconds, %d given', $seconds),
            self::INVALID_CLOCK_SKEW,
        );
    }

    public static function invalidApiKeyEntry(string $keyId, string $problem): self
    {
        return new self(sprintf('API key "%s": %s', $keyId, $problem), self::INVALID_API_KEY_ENTRY);
    }

    public static function invalidUserEntry(string $username): self
    {
        return new self(
            sprintf('User "%s" needs a password_hash() value under "hash"', $username),
            self::INVALID_USER_ENTRY,
        );
    }

    public static function invalidRealm(string $realm): self
    {
        return new self(
            sprintf('Realm "%s" must be non-empty printable text without quotes or backslashes', $realm),
            self::INVALID_REALM,
        );
    }

    public static function providerNotRegistered(string $provider): self
    {
        return new self(sprintf('Login provider "%s" is not registered', $provider), self::PROVIDER_NOT_REGISTERED);
    }

    public static function invalidPolicy(string $policy, string $problem): self
    {
        return new self(sprintf('%s: %s', $policy, $problem), self::INVALID_POLICY);
    }

    public static function invalidValue(string $type, string $problem): self
    {
        return new self(sprintf('%s: %s', $type, $problem), self::INVALID_VALUE);
    }

    public static function unusableSigningKey(string $algorithm, string $problem): self
    {
        return new self(sprintf('%s signing key: %s', $algorithm, $problem), self::UNUSABLE_SIGNING_KEY);
    }
}
