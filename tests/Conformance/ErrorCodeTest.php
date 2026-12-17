<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\ContainerFailure;
use KaririCode\Contract\Exception\ExceptionInterface;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Protocol;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The package owns AU 8400–8499 and 8800–8899 (ADR-012): the verification
 * layer uses 8400–8409 for configuration and 8410–8429 for authentication
 * failures, the login layer 8800–8899 (LoginErrorCodeTest), with its
 * configuration codes in 8880–8889; codes are unique and never reused.
 */
final class ErrorCodeTest extends TestCase
{
    #[Test]
    public function configurationCodesAreUniqueAndInRange(): void
    {
        $codes = (new \ReflectionClass(ConfigurationException::class))->getConstants();

        self::assertSame(array_values($codes), array_values(array_unique($codes)));
        foreach ($codes as $name => $code) {
            self::assertIsInt($code, $name);
            self::assertTrue(($code >= 8400 && $code <= 8409) || ($code >= 8880 && $code <= 8889), "{$name}: {$code}");
        }
    }

    #[Test]
    public function factoriesUseTheirDeclaredCodes(): void
    {
        $cases = [
            ConfigurationException::NO_SIGNING_KEYS => ConfigurationException::noSigningKeys(),
            ConfigurationException::INVALID_SIGNING_KEY => ConfigurationException::invalidSigningKey('k'),
            ConfigurationException::UNSUPPORTED_ALGORITHM => ConfigurationException::unsupportedAlgorithm('none', ['RS256']),
            ConfigurationException::EMPTY_ALGORITHM_ALLOWLIST => ConfigurationException::emptyAlgorithmAllowlist(),
            ConfigurationException::INVALID_CLOCK_SKEW => ConfigurationException::invalidClockSkew(-1),
            ConfigurationException::INVALID_API_KEY_ENTRY => ConfigurationException::invalidApiKeyEntry('k', 'bad'),
            ConfigurationException::INVALID_USER_ENTRY => ConfigurationException::invalidUserEntry('alice'),
            ConfigurationException::INVALID_REALM => ConfigurationException::invalidRealm('"'),
            ConfigurationException::PROVIDER_NOT_REGISTERED => ConfigurationException::providerNotRegistered('ldap'),
            ConfigurationException::INVALID_POLICY => ConfigurationException::invalidPolicy('PasswordPolicy', 'bad'),
            ConfigurationException::INVALID_VALUE => ConfigurationException::invalidValue('UserAccount', 'bad'),
            ConfigurationException::UNUSABLE_SIGNING_KEY => ConfigurationException::unusableSigningKey('HS256', 'bad'),
        ];

        foreach ($cases as $code => $exception) {
            self::assertSame($code, $exception->getCode());
            self::assertInstanceOf(AuthenticatorException::class, $exception);
        }
        self::assertCount(count((new \ReflectionClass(ConfigurationException::class))->getConstants()), $cases);
    }

    #[Test]
    public function authenticationCodesDoNotOverlapConfigurationCodes(): void
    {
        $failureCodes = array_map(static fn(FailureReason $reason): int => $reason->errorCode(), FailureReason::cases());
        $configurationCodes = array_values((new \ReflectionClass(ConfigurationException::class))->getConstants());

        self::assertSame([], array_intersect($failureCodes, $configurationCodes));
        self::assertLessThanOrEqual(8429, max($failureCodes));
        self::assertGreaterThanOrEqual(8410, min($failureCodes));
    }

    #[Test]
    public function exceptionsJoinTheEcosystemFamilies(): void
    {
        $configuration = ConfigurationException::noSigningKeys();
        $authentication = \KaririCode\Authenticator\Exception\AuthenticationException::invalidSignature();

        self::assertInstanceOf(ExceptionInterface::class, $configuration);
        self::assertInstanceOf(Configuration::class, $configuration);
        self::assertInstanceOf(ExceptionInterface::class, $authentication);

        // kariricode/contract 2.14 adds Unauthenticated, the family of 401 (ADR-013),
        // and AuthenticationException joins it alone.
        self::assertTrue((new \ReflectionClass($authentication))->implementsInterface(Unauthenticated::class));

        foreach ([Validation::class, NotFound::class, Configuration::class, Protocol::class, ContainerFailure::class, Runtime::class] as $family) {
            self::assertNotInstanceOf($family, $authentication);
        }
    }
}
