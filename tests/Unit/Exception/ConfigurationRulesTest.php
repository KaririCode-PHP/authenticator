<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Exception\ConfigurationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Each named constructor of ConfigurationException states its rule in a
 * fixed text and keeps what a handler needs as typed data (Specification
 * 4.8.1 §8.4, E-047; ADR-014).
 */
#[CoversClass(ConfigurationException::class)]
final class ConfigurationRulesTest extends TestCase
{
    /** The typed data of a failure that sets none. */
    private const array DEFAULTS = [
        'subject' => '',
        'setting' => '',
        'minimum' => null,
        'maximum' => null,
        'keyId' => null,
        'algorithm' => null,
        'curve' => null,
        'supported' => [],
        'provider' => null,
        'entry' => null,
    ];

    /**
     * @return iterable<string, array{\Closure(): ConfigurationException, int, string, array<string, mixed>}>
     */
    public static function rules(): iterable
    {
        yield 'clock skew' => [static fn(): ConfigurationException => ConfigurationException::clockSkewOutOfRange(), 8404, 'Clock skew must be between 0 and 300 seconds', ['setting' => 'clock skew', 'minimum' => 0, 'maximum' => 300]];
        yield 'signing key' => [static fn(): ConfigurationException => ConfigurationException::invalidSigningKey('k1'), 8401, 'A signing key must be a non-empty string', ['keyId' => 'k1']];
        yield 'algorithm' => [static fn(): ConfigurationException => ConfigurationException::unsupportedAlgorithm('none', ['HS256', 'RS256']), 8402, 'The JWT algorithm is not supported; supported: HS256, RS256', ['algorithm' => 'none', 'supported' => ['HS256', 'RS256']]];
        yield 'short secret' => [static fn(): ConfigurationException => ConfigurationException::secretTooShort('HS384', 48), 8883, 'HS384 signing key: the secret needs at least 48 bytes (RFC 7518 §3.2)', ['algorithm' => 'HS384', 'minimum' => 48]];
        yield 'empty key id' => [static fn(): ConfigurationException => ConfigurationException::emptyKeyId('RS256'), 8883, 'RS256 signing key: the key id must not be empty', ['algorithm' => 'RS256']];
        yield 'unreadable key' => [static fn(): ConfigurationException => ConfigurationException::unreadablePrivateKey('RS256'), 8883, 'RS256 signing key: the private key is not a readable PEM key', ['algorithm' => 'RS256']];
        yield 'weak RSA key' => [static fn(): ConfigurationException => ConfigurationException::rsaKeyTooWeak('RS512'), 8883, 'RS512 signing key: an RSA key of at least 2048 bits is required (RFC 7518 §3.3)', ['algorithm' => 'RS512', 'minimum' => 2048]];
        yield 'wrong curve' => [static fn(): ConfigurationException => ConfigurationException::wrongCurve('ES384', 'P-384'), 8883, 'ES384 signing key: an EC key on curve P-384 is required (RFC 7518 §3.4)', ['algorithm' => 'ES384', 'curve' => 'P-384']];
        yield 'key cannot sign' => [static fn(): ConfigurationException => ConfigurationException::keyCannotSign('ES256'), 8883, 'ES256 signing key: OpenSSL could not sign with the key', ['algorithm' => 'ES256']];
        yield 'API key hash' => [static fn(): ConfigurationException => ConfigurationException::apiKeyHashNotSha256('svc'), 8405, 'An API key entry needs "hash" as a SHA-256 hex digest', ['keyId' => 'svc']];
        yield 'empty API key' => [static fn(): ConfigurationException => ConfigurationException::emptyApiKey('svc'), 8405, 'An API key entry must not have an empty key', ['keyId' => 'svc']];
        yield 'user entry' => [static fn(): ConfigurationException => ConfigurationException::userEntryWithoutHash('alice'), 8406, 'A user entry needs a password_hash() value under "hash"', ['entry' => 'alice']];
        yield 'realm' => [static fn(): ConfigurationException => ConfigurationException::unprintableRealm(), 8407, 'The realm must be non-empty printable text without quotes or backslashes', []];
        yield 'provider' => [static fn(): ConfigurationException => ConfigurationException::providerNotRegistered('ldap'), 8880, 'The requested login provider is not registered', ['provider' => 'ldap']];
        yield 'policy range' => [static fn(): ConfigurationException => ConfigurationException::policyOutsideRange('BcryptHasher', 'cost', 10, 16), 8881, 'BcryptHasher: the cost must be between 10 and 16', ['subject' => 'BcryptHasher', 'setting' => 'cost', 'minimum' => 10, 'maximum' => 16]];
        yield 'policy floor' => [static fn(): ConfigurationException => ConfigurationException::policyBelowMinimum('LockoutPolicy', 'base', 2), 8881, 'LockoutPolicy: the base must be at least 2', ['subject' => 'LockoutPolicy', 'setting' => 'base', 'minimum' => 2, 'maximum' => null]];
        yield 'token lifetimes' => [static fn(): ConfigurationException => ConfigurationException::tokenLifetimesOutOfOrder(86_400), 8881, 'TokenPolicy: the lifetimes need 1 <= access < refresh <= 86400 seconds', ['subject' => 'TokenPolicy', 'setting' => 'lifetimes', 'maximum' => 86_400]];
        yield 'session timeouts' => [static fn(): ConfigurationException => ConfigurationException::sessionTimeoutsOutOfOrder(86_400), 8881, 'SessionPolicy: the timeouts need 60 <= idle <= absolute <= 86400 seconds', ['subject' => 'SessionPolicy', 'setting' => 'timeouts', 'maximum' => 86_400]];
        yield 'password lengths' => [static fn(): ConfigurationException => ConfigurationException::passwordLengthsOutOfOrder(), 8881, 'PasswordPolicy: the minimum length must not exceed the maximum length', ['subject' => 'PasswordPolicy']];
        yield 'reserved claim' => [static fn(): ConfigurationException => ConfigurationException::reservedClaim('sub'), 8881, 'TokenPolicy: a claim the issuer sets cannot be copied', ['subject' => 'TokenPolicy', 'entry' => 'sub']];
        yield 'breach checker' => [static fn(): ConfigurationException => ConfigurationException::breachCheckerRequired(), 8881, 'PasswordPolicyEnforcer: the policy checks breached passwords, so a BreachedPasswordChecker is required', ['subject' => 'PasswordPolicyEnforcer']];
        yield 'value range' => [static fn(): ConfigurationException => ConfigurationException::valueOutsideRange('BackupCodeSet', 'count', 1, 20), 8882, 'BackupCodeSet: the count must be between 1 and 20', ['subject' => 'BackupCodeSet', 'setting' => 'count', 'minimum' => 1, 'maximum' => 20]];
        yield 'empty value' => [static fn(): ConfigurationException => ConfigurationException::emptyValue('UserAccount', 'subject'), 8882, 'UserAccount: the subject must not be empty', ['subject' => 'UserAccount', 'setting' => 'subject']];
        yield 'not a JWT' => [static fn(): ConfigurationException => ConfigurationException::notAJwt(), 8882, 'JwtIssuer: an opaque token is not a JWT', ['subject' => 'JwtIssuer']];
        yield 'jti' => [static fn(): ConfigurationException => ConfigurationException::jtiRequired('AuthToken'), 8882, 'AuthToken: the token needs a jti (ADR-003)', ['subject' => 'AuthToken']];
        yield 'purpose' => [static fn(): ConfigurationException => ConfigurationException::notASingleUsePurpose(), 8882, 'PurposeTokens: the token type is not a single-use purpose', ['subject' => 'PurposeTokens']];
        yield 'table name' => [static fn(): ConfigurationException => ConfigurationException::invalidTableName(), 8882, 'PdoOpaqueTokenStorage: the table must be a plain name of at most 55 characters', ['subject' => 'PdoOpaqueTokenStorage']];
        yield 'duplicate provider' => [static fn(): ConfigurationException => ConfigurationException::duplicateProvider('MfaProviders', 'totp'), 8882, 'MfaProviders: two providers serve the same key', ['subject' => 'MfaProviders', 'provider' => 'totp']];
        yield 'password hash' => [static fn(): ConfigurationException => ConfigurationException::notAPasswordHash(), 8882, 'HashedPassword: the value is not a password_hash() hash', ['subject' => 'HashedPassword']];
        yield 'token pair' => [static fn(): ConfigurationException => ConfigurationException::tokenPairOutOfOrder(), 8882, 'TokenPair: it needs an access token and a refresh token, in that order', ['subject' => 'TokenPair']];
        yield 'callback provider' => [static fn(): ConfigurationException => ConfigurationException::callbackProviderRequired(), 8882, 'SocialLogin: with more than one provider, complete() needs the provider whose redirect URI received the response (RFC 9700 §4.4.2)', ['subject' => 'SocialLogin']];
    }

    /**
     * @param \Closure(): ConfigurationException $build
     * @param array<string, mixed>               $data
     */
    #[DataProvider('rules')]
    #[Test]
    public function eachRuleHasAFixedTextAndTypedData(\Closure $build, int $code, string $message, array $data): void
    {
        $refused = $build();

        self::assertSame([$code, $message], [$refused->getCode(), $refused->getMessage()]);
        self::assertSame(array_replace(self::DEFAULTS, $data), self::data($refused));
    }

    /**
     * @return iterable<string, array{\Closure(): ConfigurationException, int, string, array<string, mixed>}>
     */
    public static function deprecatedRules(): iterable
    {
        yield 'clock skew' => [static fn(): ConfigurationException => ConfigurationException::invalidClockSkew(301), 8404, 'Clock skew must be between 0 and 300 seconds', ['setting' => 'clock skew', 'minimum' => 0, 'maximum' => 300]];
        yield 'API key entry' => [static fn(): ConfigurationException => ConfigurationException::invalidApiKeyEntry('svc', 'too short'), 8405, 'API key "svc": too short', ['keyId' => 'svc']];
        yield 'user entry' => [static fn(): ConfigurationException => ConfigurationException::invalidUserEntry('alice'), 8406, 'A user entry needs a password_hash() value under "hash"', ['entry' => 'alice']];
        yield 'realm' => [static fn(): ConfigurationException => ConfigurationException::invalidRealm('a"b'), 8407, 'The realm must be non-empty printable text without quotes or backslashes', []];
        yield 'policy' => [static fn(): ConfigurationException => ConfigurationException::invalidPolicy('LockoutPolicy', 'too strict'), 8881, 'LockoutPolicy: too strict', ['subject' => 'LockoutPolicy']];
        yield 'value' => [static fn(): ConfigurationException => ConfigurationException::invalidValue('UserAccount', 'empty'), 8882, 'UserAccount: empty', ['subject' => 'UserAccount']];
        yield 'signing key' => [static fn(): ConfigurationException => ConfigurationException::unusableSigningKey('HS256', 'too short'), 8883, 'HS256 signing key: too short', ['algorithm' => 'HS256']];
    }

    /**
     * @param \Closure(): ConfigurationException $build
     * @param array<string, mixed>               $data
     */
    #[DataProvider('deprecatedRules')]
    #[Test]
    public function aDeprecatedConstructorStillBuildsItsFailureUntil7(\Closure $build, int $code, string $message, array $data): void
    {
        $refused = $build();

        self::assertSame([$code, $message], [$refused->getCode(), $refused->getMessage()]);
        self::assertSame(array_replace(self::DEFAULTS, $data), self::data($refused));
    }

    /**
     * @return array<string, mixed>
     */
    private static function data(ConfigurationException $refused): array
    {
        return [
            'subject' => $refused->subject,
            'setting' => $refused->setting,
            'minimum' => $refused->minimum,
            'maximum' => $refused->maximum,
            'keyId' => $refused->keyId,
            'algorithm' => $refused->algorithm,
            'curve' => $refused->curve,
            'supported' => $refused->supported,
            'provider' => $refused->provider,
            'entry' => $refused->entry,
        ];
    }
}
