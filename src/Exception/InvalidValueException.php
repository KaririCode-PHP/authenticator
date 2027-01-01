<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A value given to a component of the login layer that breaks one of its
 * rules.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised when the component is
 * built or the value is created.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The component, the setting and its bounds are `$subject`, `$setting`,
 * `$minimum` and `$maximum`; the provider is `$provider`.
 * Family Configuration; code 8882 (`CODE`).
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
 * use KaririCode\Authenticator\Exception\InvalidValueException;
 * use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
 *
 * try {
 *     new PdoOpaqueTokenStorage(new PDO('sqlite::memory:'), table: 'tokens; DROP TABLE users');
 * } catch (InvalidValueException $refused) {
 *     assert($refused->getCode() === 8882);
 *     assert($refused->subject === 'PdoOpaqueTokenStorage');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; OWASP SQL Injection Prevention Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
 *
 * @api
 */
final class InvalidValueException extends ConfigurationException implements Configuration
{
    public const int CODE = 8882;

    /** The class or policy whose setting breaks its rule; empty when the rule names none. */
    public private(set) string $subject = '';

    /** The setting that breaks its rule. */
    public private(set) string $setting = '';

    /** The least value the setting accepts, when its rule is a bound. */
    public private(set) ?int $minimum = null;

    /** The greatest value the setting accepts, when its rule is a range. */
    public private(set) ?int $maximum = null;

    /** The login or MFA provider the failure concerns. */
    public private(set) ?string $provider = null;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function outsideRange(string $subject, string $setting, int $minimum, int $maximum): self
    {
        $invalid = self::value($subject, sprintf('the %s must be between %d and %d', $setting, $minimum, $maximum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function empty(string $subject, string $setting): self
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

    /** @param string $subject the class that got the name */
    public static function invalidTableName(string $subject = 'PdoOpaqueTokenStorage'): self
    {
        return self::value($subject, 'the table must be a plain name of at most 55 characters');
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

    /** A value that breaks a rule this class states. */
    private static function value(string $subject, string $rule): self
    {
        $invalid = new self(sprintf('%s: %s', $subject, $rule));
        $invalid->subject = $subject;

        return $invalid;
    }
}
