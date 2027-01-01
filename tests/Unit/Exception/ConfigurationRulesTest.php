<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\EmptyAlgorithmAllowlistException;
use KaririCode\Authenticator\Exception\InvalidApiKeyEntryException;
use KaririCode\Authenticator\Exception\InvalidClockSkewException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Exception\InvalidRealmException;
use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
use KaririCode\Authenticator\Exception\InvalidUserEntryException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\NoSigningKeysException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
use KaririCode\Contract\Exception\Configuration;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Each configuration rule has its class, a fixed text and the typed data a
 * handler needs, and every class is a ConfigurationException of the
 * Configuration family (Specification 4.8.1 §8.4, E-047; ADR-015).
 */
#[CoversClass(ConfigurationException::class)]
#[CoversClass(NoSigningKeysException::class)]
#[CoversClass(InvalidSigningKeyException::class)]
#[CoversClass(UnsupportedSigningAlgorithmException::class)]
#[CoversClass(EmptyAlgorithmAllowlistException::class)]
#[CoversClass(InvalidClockSkewException::class)]
#[CoversClass(InvalidApiKeyEntryException::class)]
#[CoversClass(InvalidUserEntryException::class)]
#[CoversClass(InvalidRealmException::class)]
#[CoversClass(ProviderNotRegisteredException::class)]
#[CoversClass(InvalidPolicyException::class)]
#[CoversClass(InvalidValueException::class)]
#[CoversClass(UnusableSigningKeyException::class)]
final class ConfigurationRulesTest extends TestCase
{
    /** The data of a policy failure that sets none of it. */
    private const array POLICY = ['subject' => '', 'setting' => '', 'minimum' => null, 'maximum' => null, 'claim' => null];

    /** The data of a value failure that sets none of it. */
    private const array VALUE = ['subject' => '', 'setting' => '', 'minimum' => null, 'maximum' => null, 'provider' => null];

    /** The data of a signing key failure that sets none of it. */
    private const array SIGNING_KEY = ['algorithm' => '', 'curve' => null, 'minimum' => null];

    /**
     * @return iterable<string, array{\Closure(): ConfigurationException, class-string<ConfigurationException>, string, array<string, mixed>}>
     */
    public static function rules(): iterable
    {
        yield 'no signing keys' => [static fn(): NoSigningKeysException => NoSigningKeysException::forValidator(), NoSigningKeysException::class, 'JwtValidator needs at least one signing key', []];
        yield 'signing key' => [static fn(): InvalidSigningKeyException => InvalidSigningKeyException::empty('k1'), InvalidSigningKeyException::class, 'A signing key must be a non-empty string', ['keyId' => 'k1']];
        yield 'algorithm' => [static fn(): UnsupportedSigningAlgorithmException => UnsupportedSigningAlgorithmException::named('none', ['HS256', 'RS256']), UnsupportedSigningAlgorithmException::class, 'The JWT algorithm is not supported; supported: HS256, RS256', ['algorithm' => 'none', 'supported' => ['HS256', 'RS256']]];
        yield 'empty allowlist' => [static fn(): EmptyAlgorithmAllowlistException => EmptyAlgorithmAllowlistException::given(), EmptyAlgorithmAllowlistException::class, 'The JWT algorithm allowlist must not be empty', []];
        yield 'clock skew' => [static fn(): InvalidClockSkewException => InvalidClockSkewException::outOfRange(300), InvalidClockSkewException::class, 'Clock skew must be between 0 and 300 seconds', ['minimum' => 0, 'maximum' => 300]];
        yield 'short secret' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::secretTooShort('HS384', 48), UnusableSigningKeyException::class, 'HS384 signing key: the secret needs at least 48 bytes (RFC 7518 §3.2)', ['algorithm' => 'HS384', 'minimum' => 48] + self::SIGNING_KEY];
        yield 'no secret' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::notASecret('HS256'), UnusableSigningKeyException::class, 'HS256 signing key: neither PEM text nor a file:// path is an HMAC secret', ['algorithm' => 'HS256'] + self::SIGNING_KEY];
        yield 'empty key id' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::emptyKeyId('RS256'), UnusableSigningKeyException::class, 'RS256 signing key: the key id must not be empty', ['algorithm' => 'RS256'] + self::SIGNING_KEY];
        yield 'unreadable key' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::unreadablePrivateKey('RS256'), UnusableSigningKeyException::class, 'RS256 signing key: the private key is not a readable PEM key', ['algorithm' => 'RS256'] + self::SIGNING_KEY];
        yield 'weak RSA key' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::rsaKeyTooWeak('RS512'), UnusableSigningKeyException::class, 'RS512 signing key: an RSA key of at least 2048 bits is required (RFC 7518 §3.3)', ['algorithm' => 'RS512', 'minimum' => 2048] + self::SIGNING_KEY];
        yield 'wrong curve' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::wrongCurve('ES384', 'P-384'), UnusableSigningKeyException::class, 'ES384 signing key: an EC key on curve P-384 is required (RFC 7518 §3.4)', ['algorithm' => 'ES384', 'curve' => 'P-384'] + self::SIGNING_KEY];
        yield 'key cannot sign' => [static fn(): UnusableSigningKeyException => UnusableSigningKeyException::keyCannotSign('ES256'), UnusableSigningKeyException::class, 'ES256 signing key: OpenSSL could not sign with the key', ['algorithm' => 'ES256'] + self::SIGNING_KEY];
        yield 'API key hash' => [static fn(): InvalidApiKeyEntryException => InvalidApiKeyEntryException::hashNotSha256('svc'), InvalidApiKeyEntryException::class, 'An API key entry needs "hash" as a SHA-256 hex digest', ['keyId' => 'svc']];
        yield 'empty API key' => [static fn(): InvalidApiKeyEntryException => InvalidApiKeyEntryException::emptyKey('svc'), InvalidApiKeyEntryException::class, 'An API key entry must not have an empty key', ['keyId' => 'svc']];
        yield 'user entry' => [static fn(): InvalidUserEntryException => InvalidUserEntryException::withoutHash('alice'), InvalidUserEntryException::class, 'A user entry needs a password_hash() value under "hash"', ['username' => 'alice']];
        yield 'realm' => [static fn(): InvalidRealmException => InvalidRealmException::unprintable(), InvalidRealmException::class, 'The realm must be non-empty printable text without quotes or backslashes', []];
        yield 'provider' => [static fn(): ProviderNotRegisteredException => ProviderNotRegisteredException::named('ldap'), ProviderNotRegisteredException::class, 'The requested login provider is not registered', ['provider' => 'ldap']];
        yield 'policy range' => [static fn(): InvalidPolicyException => InvalidPolicyException::outsideRange('BcryptHasher', 'cost', 10, 16), InvalidPolicyException::class, 'BcryptHasher: the cost must be between 10 and 16', ['subject' => 'BcryptHasher', 'setting' => 'cost', 'minimum' => 10, 'maximum' => 16] + self::POLICY];
        yield 'policy floor' => [static fn(): InvalidPolicyException => InvalidPolicyException::belowMinimum('LockoutPolicy', 'base', 2), InvalidPolicyException::class, 'LockoutPolicy: the base must be at least 2', ['subject' => 'LockoutPolicy', 'setting' => 'base', 'minimum' => 2] + self::POLICY];
        yield 'token lifetimes' => [static fn(): InvalidPolicyException => InvalidPolicyException::tokenLifetimesOutOfOrder(86_400), InvalidPolicyException::class, 'TokenPolicy: the lifetimes need 1 <= access < refresh <= 86400 seconds', ['subject' => 'TokenPolicy', 'setting' => 'lifetimes', 'maximum' => 86_400] + self::POLICY];
        yield 'session timeouts' => [static fn(): InvalidPolicyException => InvalidPolicyException::sessionTimeoutsOutOfOrder(86_400), InvalidPolicyException::class, 'SessionPolicy: the timeouts need 60 <= idle <= absolute <= 86400 seconds', ['subject' => 'SessionPolicy', 'setting' => 'timeouts', 'maximum' => 86_400] + self::POLICY];
        yield 'password lengths' => [static fn(): InvalidPolicyException => InvalidPolicyException::passwordLengthsOutOfOrder(), InvalidPolicyException::class, 'PasswordPolicy: the minimum length must not exceed the maximum length', ['subject' => 'PasswordPolicy'] + self::POLICY];
        yield 'reserved claim' => [static fn(): InvalidPolicyException => InvalidPolicyException::reservedClaim('sub'), InvalidPolicyException::class, 'TokenPolicy: a claim the issuer sets cannot be copied', ['subject' => 'TokenPolicy', 'claim' => 'sub'] + self::POLICY];
        yield 'breach checker' => [static fn(): InvalidPolicyException => InvalidPolicyException::breachCheckerRequired(), InvalidPolicyException::class, 'PasswordPolicyEnforcer: the policy checks breached passwords, so a BreachedPasswordChecker is required', ['subject' => 'PasswordPolicyEnforcer'] + self::POLICY];
        yield 'value range' => [static fn(): InvalidValueException => InvalidValueException::outsideRange('BackupCodeSet', 'count', 1, 20), InvalidValueException::class, 'BackupCodeSet: the count must be between 1 and 20', ['subject' => 'BackupCodeSet', 'setting' => 'count', 'minimum' => 1, 'maximum' => 20] + self::VALUE];
        yield 'empty value' => [static fn(): InvalidValueException => InvalidValueException::empty('UserAccount', 'subject'), InvalidValueException::class, 'UserAccount: the subject must not be empty', ['subject' => 'UserAccount', 'setting' => 'subject'] + self::VALUE];
        yield 'not a JWT' => [static fn(): InvalidValueException => InvalidValueException::notAJwt(), InvalidValueException::class, 'JwtIssuer: an opaque token is not a JWT', ['subject' => 'JwtIssuer'] + self::VALUE];
        yield 'jti' => [static fn(): InvalidValueException => InvalidValueException::jtiRequired('AuthToken'), InvalidValueException::class, 'AuthToken: the token needs a jti (ADR-003)', ['subject' => 'AuthToken'] + self::VALUE];
        yield 'purpose' => [static fn(): InvalidValueException => InvalidValueException::notASingleUsePurpose(), InvalidValueException::class, 'PurposeTokens: the token type is not a single-use purpose', ['subject' => 'PurposeTokens'] + self::VALUE];
        yield 'table name' => [static fn(): InvalidValueException => InvalidValueException::invalidTableName(), InvalidValueException::class, 'PdoOpaqueTokenStorage: the table must be a plain name of at most 55 characters', ['subject' => 'PdoOpaqueTokenStorage'] + self::VALUE];
        yield 'table name of the counters' => [static fn(): InvalidValueException => InvalidValueException::invalidTableName('PdoCounterStore'), InvalidValueException::class, 'PdoCounterStore: the table must be a plain name of at most 55 characters', ['subject' => 'PdoCounterStore'] + self::VALUE];
        yield 'duplicate provider' => [static fn(): InvalidValueException => InvalidValueException::duplicateProvider('MfaProviders', 'totp'), InvalidValueException::class, 'MfaProviders: two providers serve the same key', ['subject' => 'MfaProviders', 'provider' => 'totp'] + self::VALUE];
        yield 'password hash' => [static fn(): InvalidValueException => InvalidValueException::notAPasswordHash(), InvalidValueException::class, 'HashedPassword: the value is not a password_hash() hash', ['subject' => 'HashedPassword'] + self::VALUE];
        yield 'token pair' => [static fn(): InvalidValueException => InvalidValueException::tokenPairOutOfOrder(), InvalidValueException::class, 'TokenPair: it needs an access token and a refresh token, in that order', ['subject' => 'TokenPair'] + self::VALUE];
        yield 'callback provider' => [static fn(): InvalidValueException => InvalidValueException::callbackProviderRequired(), InvalidValueException::class, 'SocialLogin: with more than one provider, complete() needs the provider whose redirect URI received the response (RFC 9700 §4.4.2)', ['subject' => 'SocialLogin'] + self::VALUE];
    }

    /**
     * @param \Closure(): ConfigurationException      $build
     * @param class-string<ConfigurationException>    $class
     * @param array<string, mixed>                    $data
     */
    #[DataProvider('rules')]
    #[Test]
    public function eachRuleHasAFixedTextAndTypedData(\Closure $build, string $class, string $message, array $data): void
    {
        $refused = $build();
        $public = get_object_vars($refused);
        ksort($public);
        ksort($data);

        self::assertInstanceOf($class, $refused);
        self::assertInstanceOf(Configuration::class, $refused);
        self::assertSame([\constant($class . '::CODE'), $message], [$refused->getCode(), $refused->getMessage()]);
        self::assertSame($data, $public);
    }
}
