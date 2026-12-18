<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\AuthenticationUnavailableException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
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
use KaririCode\Contract\Exception\ContainerFailure;
use KaririCode\Contract\Exception\ExceptionInterface;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Protocol;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The package owns AU 8400–8499 and 8800–8899 (ADR-012): the verification
 * layer uses 8400–8409 for configuration and 8410–8429 for authentication
 * failures, the login layer 8800–8899 (LoginErrorCodeTest), with its
 * configuration codes in 8880–8889. Each code has its final class (ADR-015);
 * codes are unique and never reused.
 */
#[CoversNothing]
final class ErrorCodeTest extends TestCase
{
    /** The configuration failures of the verification layer (8400–8409) and of the login layer (8880–8889). */
    private const array CONFIGURATION = [
        NoSigningKeysException::class,
        InvalidSigningKeyException::class,
        UnsupportedSigningAlgorithmException::class,
        EmptyAlgorithmAllowlistException::class,
        InvalidClockSkewException::class,
        InvalidApiKeyEntryException::class,
        InvalidUserEntryException::class,
        InvalidRealmException::class,
        ProviderNotRegisteredException::class,
        InvalidPolicyException::class,
        InvalidValueException::class,
        UnusableSigningKeyException::class,
    ];

    #[Test]
    public function configurationCodesAreUniqueAndInRange(): void
    {
        $codes = array_map(static fn(string $class): mixed => \constant($class . '::CODE'), self::CONFIGURATION);

        self::assertSame($codes, array_values(array_unique($codes)));
        foreach (self::CONFIGURATION as $index => $class) {
            $code = $codes[$index];
            self::assertIsInt($code, $class);
            self::assertTrue(($code >= 8400 && $code <= 8409) || ($code >= 8880 && $code <= 8889), "{$class}: {$code}");
            self::assertTrue(is_subclass_of($class, ConfigurationException::class), "{$class} is a ConfigurationException");
            self::assertTrue(is_a($class, Configuration::class, true), "{$class} is of the Configuration family");
        }
    }

    #[Test]
    public function factoriesUseTheirDeclaredCodes(): void
    {
        $cases = [
            NoSigningKeysException::forValidator(),
            InvalidSigningKeyException::empty('k'),
            UnsupportedSigningAlgorithmException::named('none', ['RS256']),
            EmptyAlgorithmAllowlistException::given(),
            InvalidClockSkewException::outOfRange(300),
            InvalidApiKeyEntryException::hashNotSha256('k'),
            InvalidUserEntryException::withoutHash('alice'),
            InvalidRealmException::unprintable(),
            ProviderNotRegisteredException::named('ldap'),
            InvalidPolicyException::passwordLengthsOutOfOrder(),
            InvalidValueException::notAPasswordHash(),
            UnusableSigningKeyException::emptyKeyId('HS256'),
        ];

        self::assertSame(self::CONFIGURATION, array_map(static fn(AuthenticatorException $built): string => $built::class, $cases), 'every class has a case');
        foreach ($cases as $exception) {
            self::assertSame(\constant($exception::class . '::CODE'), $exception->getCode(), $exception::class);
        }
    }

    #[Test]
    public function eachReasonHasItsClassAndCode(): void
    {
        $classes = [];
        foreach (FailureReason::cases() as $reason) {
            $failure = AuthenticationException::forFailure($reason);
            $classes[] = $failure::class;

            self::assertSame([$reason, $reason->errorCode()], [$failure->reason, $failure->getCode()], $reason->name);
            self::assertSame($reason->errorCode(), \constant($failure::class . '::CODE'), $failure::class);
            self::assertGreaterThanOrEqual(8410, $failure->getCode());
            self::assertLessThanOrEqual(8429, $failure->getCode());
        }

        self::assertCount(count(FailureReason::cases()), array_unique($classes), 'one class per reason');
    }

    #[Test]
    public function exceptionsJoinTheEcosystemFamilies(): void
    {
        $configuration = NoSigningKeysException::forValidator();
        self::assertInstanceOf(ExceptionInterface::class, $configuration);
        self::assertInstanceOf(Configuration::class, $configuration);

        // kariricode/contract 2.14 adds Unauthenticated, the family of 401 (ADR-013);
        // an authentication that could not run is a fault of the server, Runtime (ADR-014).
        foreach (FailureReason::cases() as $reason) {
            $authentication = AuthenticationException::forFailure($reason);
            $own = $authentication instanceof AuthenticationUnavailableException ? Runtime::class : Unauthenticated::class;

            self::assertInstanceOf(ExceptionInterface::class, $authentication);
            self::assertInstanceOf($own, $authentication, $reason->name);
            foreach ([Validation::class, NotFound::class, Configuration::class, Protocol::class, ContainerFailure::class, Runtime::class, Unauthenticated::class] as $family) {
                if ($family !== $own) {
                    self::assertNotInstanceOf($family, $authentication, $reason->name);
                }
            }
        }
    }
}
