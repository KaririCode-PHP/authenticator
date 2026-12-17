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
 * material, and never repeat a rejected value: each named constructor states
 * one rule, and the setting, its bounds, the key, the algorithm, the curve,
 * the provider and the entry are typed properties (Specification 4.8.1 §8.4,
 * E-047). The class carries several codes until 7.0.0 gives each rule a
 * class (ADR-014).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     new JwtValidator(['default' => $pem], new JwtValidationPolicy(allowedAlgorithms: ['none']));
 *     // ConfigurationException 8402: The JWT algorithm is not supported; supported: HS256, ...
 *     // $e->algorithm === 'none'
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

    /** The class or policy whose setting breaks its rule; empty when the rule names none. */
    public private(set) string $subject = '';

    /** The setting that breaks its rule. */
    public private(set) string $setting = '';

    /** The least value the setting accepts, when its rule is a bound. */
    public private(set) ?int $minimum = null;

    /** The greatest value the setting accepts, when its rule is a range. */
    public private(set) ?int $maximum = null;

    /** The signing or API key the failure concerns. */
    public private(set) ?string $keyId = null;

    /** The algorithm the failure concerns. */
    public private(set) ?string $algorithm = null;

    /** The EC curve the algorithm of the signing key requires. */
    public private(set) ?string $curve = null;

    /**
     * The algorithms the component supports, when the rejected algorithm is not one of them.
     *
     * @var list<string>
     */
    public private(set) array $supported = [];

    /** The login or MFA provider the failure concerns. */
    public private(set) ?string $provider = null;

    /** The user entry or the claim the failure concerns. */
    public private(set) ?string $entry = null;

    private function __construct(string $message, int $code)
    {
        parent::__construct($message, $code);
    }

    // ── Signing keys and algorithms ──────────────────────────────────────

    public static function noSigningKeys(): self
    {
        return new self('JwtValidator needs at least one signing key', self::NO_SIGNING_KEYS);
    }

    public static function invalidSigningKey(string $keyId): self
    {
        $invalid = new self('A signing key must be a non-empty string', self::INVALID_SIGNING_KEY);
        $invalid->keyId = $keyId;

        return $invalid;
    }

    /**
     * @param list<string> $supported
     */
    public static function unsupportedAlgorithm(string $algorithm, array $supported): self
    {
        $unsupported = new self(
            sprintf('The JWT algorithm is not supported; supported: %s', implode(', ', $supported)),
            self::UNSUPPORTED_ALGORITHM,
        );
        $unsupported->algorithm = $algorithm;
        $unsupported->supported = $supported;

        return $unsupported;
    }

    public static function emptyAlgorithmAllowlist(): self
    {
        return new self('The JWT algorithm allowlist must not be empty', self::EMPTY_ALGORITHM_ALLOWLIST);
    }

    public static function clockSkewOutOfRange(): self
    {
        $invalid = new self('Clock skew must be between 0 and 300 seconds', self::INVALID_CLOCK_SKEW);
        $invalid->setting = 'clock skew';
        $invalid->minimum = 0;
        $invalid->maximum = 300;

        return $invalid;
    }

    public static function secretTooShort(string $algorithm, int $minimumBytes): self
    {
        $unusable = self::unusable($algorithm, sprintf('the secret needs at least %d bytes (RFC 7518 §3.2)', $minimumBytes));
        $unusable->minimum = $minimumBytes;

        return $unusable;
    }

    public static function emptyKeyId(string $algorithm): self
    {
        return self::unusable($algorithm, 'the key id must not be empty');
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

    // ── API keys, users and realms ───────────────────────────────────────

    public static function apiKeyHashNotSha256(string $keyId): self
    {
        $invalid = new self('An API key entry needs "hash" as a SHA-256 hex digest', self::INVALID_API_KEY_ENTRY);
        $invalid->keyId = $keyId;

        return $invalid;
    }

    public static function emptyApiKey(string $keyId): self
    {
        $invalid = new self('An API key entry must not have an empty key', self::INVALID_API_KEY_ENTRY);
        $invalid->keyId = $keyId;

        return $invalid;
    }

    public static function userEntryWithoutHash(string $username): self
    {
        $invalid = new self('A user entry needs a password_hash() value under "hash"', self::INVALID_USER_ENTRY);
        $invalid->entry = $username;

        return $invalid;
    }

    public static function unprintableRealm(): self
    {
        return new self('The realm must be non-empty printable text without quotes or backslashes', self::INVALID_REALM);
    }

    public static function providerNotRegistered(string $provider): self
    {
        $missing = new self('The requested login provider is not registered', self::PROVIDER_NOT_REGISTERED);
        $missing->provider = $provider;

        return $missing;
    }

    // ── Policies ─────────────────────────────────────────────────────────

    public static function policyOutsideRange(string $policy, string $setting, int $minimum, int $maximum): self
    {
        $invalid = self::policy($policy, sprintf('the %s must be between %d and %d', $setting, $minimum, $maximum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function policyBelowMinimum(string $policy, string $setting, int $minimum): self
    {
        $invalid = self::policy($policy, sprintf('the %s must be at least %d', $setting, $minimum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;

        return $invalid;
    }

    public static function tokenLifetimesOutOfOrder(int $maximum): self
    {
        $invalid = self::policy('TokenPolicy', sprintf('the lifetimes need 1 <= access < refresh <= %d seconds', $maximum));
        $invalid->setting = 'lifetimes';
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function sessionTimeoutsOutOfOrder(int $maximum): self
    {
        $invalid = self::policy('SessionPolicy', sprintf('the timeouts need 60 <= idle <= absolute <= %d seconds', $maximum));
        $invalid->setting = 'timeouts';
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function passwordLengthsOutOfOrder(): self
    {
        return self::policy('PasswordPolicy', 'the minimum length must not exceed the maximum length');
    }

    public static function reservedClaim(string $claim): self
    {
        $invalid = self::policy('TokenPolicy', 'a claim the issuer sets cannot be copied');
        $invalid->entry = $claim;

        return $invalid;
    }

    public static function breachCheckerRequired(): self
    {
        return self::policy('PasswordPolicyEnforcer', 'the policy checks breached passwords, so a BreachedPasswordChecker is required');
    }

    // ── Values ───────────────────────────────────────────────────────────

    public static function valueOutsideRange(string $subject, string $setting, int $minimum, int $maximum): self
    {
        $invalid = self::value($subject, sprintf('the %s must be between %d and %d', $setting, $minimum, $maximum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function emptyValue(string $subject, string $setting): self
    {
        $invalid = self::value($subject, sprintf('the %s must not be empty', $setting));
        $invalid->setting = $setting;

        return $invalid;
    }

    public static function notAJwt(): self
    {
        return self::value('JwtIssuer', 'an opaque token is not a JWT');
    }

    public static function jtiRequired(string $subject): self
    {
        return self::value($subject, 'the token needs a jti (ADR-003)');
    }

    public static function notASingleUsePurpose(): self
    {
        return self::value('PurposeTokens', 'the token type is not a single-use purpose');
    }

    public static function invalidTableName(): self
    {
        return self::value('PdoOpaqueTokenStorage', 'the table must be a plain name of at most 55 characters');
    }

    public static function duplicateProvider(string $subject, string $provider): self
    {
        $invalid = self::value($subject, 'two providers serve the same key');
        $invalid->provider = $provider;

        return $invalid;
    }

    public static function notAPasswordHash(): self
    {
        return self::value('HashedPassword', 'the value is not a password_hash() hash');
    }

    public static function tokenPairOutOfOrder(): self
    {
        return self::value('TokenPair', 'it needs an access token and a refresh token, in that order');
    }

    public static function callbackProviderRequired(): self
    {
        return self::value(
            'SocialLogin',
            'with more than one provider, complete() needs the provider whose redirect URI received the response (RFC 9700 §4.4.2)',
        );
    }

    // ── Deprecated: text from the caller ─────────────────────────────────

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use clockSkewOutOfRange(), whose message never repeats the rejected value (Specification 4.8.1 §8.4, E-047; ADR-014).
     */
    public static function invalidClockSkew(int $seconds): self
    {
        return self::clockSkewOutOfRange();
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use the named constructor of the rule, which states it (Specification 4.8.1 §8.4; ADR-014).
     */
    public static function invalidApiKeyEntry(string $keyId, string $problem): self
    {
        $invalid = new self(sprintf('API key "%s": %s', $keyId, $problem), self::INVALID_API_KEY_ENTRY);
        $invalid->keyId = $keyId;

        return $invalid;
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use userEntryWithoutHash(), whose message never names the user (Specification 4.8.1 §8.4, E-047; ADR-014).
     */
    public static function invalidUserEntry(string $username): self
    {
        return self::userEntryWithoutHash($username);
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use unprintableRealm(), whose message never repeats the rejected value (Specification 4.8.1 §8.4, E-047; ADR-014).
     */
    public static function invalidRealm(string $realm): self
    {
        return self::unprintableRealm();
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use the named constructor of the rule, which states it (Specification 4.8.1 §8.4; ADR-014).
     */
    public static function invalidPolicy(string $policy, string $problem): self
    {
        return self::policy($policy, $problem);
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use the named constructor of the rule, which states it (Specification 4.8.1 §8.4; ADR-014).
     */
    public static function invalidValue(string $type, string $problem): self
    {
        return self::value($type, $problem);
    }

    /**
     * @deprecated 6.1.0 Removed in 7.0.0: use the named constructor of the rule, which states it (Specification 4.8.1 §8.4; ADR-014).
     */
    public static function unusableSigningKey(string $algorithm, string $problem): self
    {
        return self::unusable($algorithm, $problem);
    }

    // ── Internal ─────────────────────────────────────────────────────────

    /** A policy that breaks a rule this class states. */
    private static function policy(string $policy, string $rule): self
    {
        $invalid = new self(sprintf('%s: %s', $policy, $rule), self::INVALID_POLICY);
        $invalid->subject = $policy;

        return $invalid;
    }

    /** A value that breaks a rule this class states. */
    private static function value(string $subject, string $rule): self
    {
        $invalid = new self(sprintf('%s: %s', $subject, $rule), self::INVALID_VALUE);
        $invalid->subject = $subject;

        return $invalid;
    }

    /** A signing key that breaks a rule this class states. */
    private static function unusable(string $algorithm, string $rule): self
    {
        $unusable = new self(sprintf('%s signing key: %s', $algorithm, $rule), self::UNUSABLE_SIGNING_KEY);
        $unusable->algorithm = $algorithm;

        return $unusable;
    }
}
