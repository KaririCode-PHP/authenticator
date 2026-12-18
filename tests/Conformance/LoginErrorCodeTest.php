<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\AccountPermanentlyLockedException;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use KaririCode\Authenticator\Exception\BreachedPasswordException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\ForeignIdentityException;
use KaririCode\Authenticator\Exception\InvalidMfaCodeException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\MfaFailedException;
use KaririCode\Authenticator\Exception\MfaNotEnrolledException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\PasswordRejectedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use KaririCode\Authenticator\Exception\TokenRevokedException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\ContainerFailure;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Protocol;
use KaririCode\Contract\Exception\ResourceExhausted;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The login layer's codes (ADR-012, ADR-015): AU 8800–8899 in blocks of
 * ten, one final class per code, each under the category of its block;
 * the codes ADR-010 moved from 7010–7109 shifted by 1790; 8880–8889 hold
 * the configuration of the login layer.
 */
#[CoversNothing]
final class LoginErrorCodeTest extends TestCase
{
    /** Each block: its first code, the category its classes extend and the classes whose codes it holds. */
    private const array BLOCKS = [
        8800 => [LoginFailedException::class, [LoginDeniedException::class, ForeignIdentityException::class, AccountNotFoundException::class, LoginContextExpiredException::class, LoginProviderFailedException::class]],
        8810 => [AccountLockedException::class, [AccountTemporarilyLockedException::class, AccountPermanentlyLockedException::class]],
        8830 => [AuthenticatorException::class, [TokenRevokedException::class]],
        8860 => [MfaFailedException::class, [InvalidMfaCodeException::class, MfaNotEnrolledException::class]],
        8870 => [AuthenticatorException::class, [RateLimitExceededException::class]],
        8880 => [ConfigurationException::class, [ProviderNotRegisteredException::class, InvalidPolicyException::class, InvalidValueException::class, UnusableSigningKeyException::class]],
        8890 => [PasswordRejectedException::class, [PasswordPolicyViolationException::class, BreachedPasswordException::class, BreachCheckUnavailableException::class]],
    ];

    #[Test]
    public function eachClassKeepsItsCodeInsideItsBlockAndCategory(): void
    {
        foreach (self::BLOCKS as $first => [$category, $classes]) {
            foreach ($classes as $class) {
                $code = \constant($class . '::CODE');
                self::assertIsInt($code, $class);
                self::assertGreaterThanOrEqual($first, $code, $class);
                self::assertLessThanOrEqual($first + 9, $code, $class);
                self::assertTrue(is_subclass_of($class, $category), "{$class} extends {$category}");
            }
        }
    }

    #[Test]
    public function factoriesUseTheirDeclaredCodes(): void
    {
        $previous = new \LogicException('store down');
        $cases = [
            LoginDeniedException::invalidCredentials(),
            ForeignIdentityException::returnedBy('password'),
            AccountNotFoundException::forPrincipal(),
            LoginContextExpiredException::mustRestart(),
            LoginProviderFailedException::unavailable('password', $previous),
            AccountTemporarilyLockedException::until(new \DateTimeImmutable('@1800000000')),
            AccountPermanentlyLockedException::untilUnlocked(),
            TokenRevokedException::refreshReuse(),
            InvalidMfaCodeException::rejected(),
            MfaNotEnrolledException::forAccount(),
            RateLimitExceededException::login(30),
            ProviderNotRegisteredException::named('ldap'),
            InvalidPolicyException::passwordLengthsOutOfOrder(),
            InvalidValueException::notAJwt(),
            UnusableSigningKeyException::keyCannotSign('ES256'),
            PasswordPolicyViolationException::violations(['too short']),
            BreachedPasswordException::found(),
            BreachCheckUnavailableException::checkerFailed($previous),
        ];

        $classes = array_merge(...array_map(static fn(array $block): array => $block[1], array_values(self::BLOCKS)));
        self::assertSame($classes, array_map(static fn(AuthenticatorException $built): string => $built::class, $cases), 'every class has a case, in the order of its block');
        foreach ($cases as $exception) {
            self::assertSame(\constant($exception::class . '::CODE'), $exception->getCode(), $exception::class);
        }
    }

    #[Test]
    public function codesAreUniqueAcrossBothLayers(): void
    {
        $codes = [];
        foreach (new \DirectoryIterator(__DIR__ . '/../../src/Exception') as $file) {
            $class = 'KaririCode\\Authenticator\\Exception\\' . $file->getBasename('.php');
            if ($file->isFile() && class_exists($class) && !(new \ReflectionClass($class))->isAbstract() && \defined($class . '::CODE')) {
                $codes[$class] = \constant($class . '::CODE');
            }
        }

        self::assertCount(count($codes), array_unique($codes), 'one class per code');
        foreach ($codes as $class => $code) {
            self::assertTrue(($code >= 8400 && $code <= 8499) || ($code >= 8800 && $code <= 8899), "{$class}: {$code} inside AU 8400–8499 or 8800–8899");
        }
    }

    /** ADR-013, ADR-014: the family of each failure gives it its answer at an edge. */
    #[Test]
    public function eachLoginFailureJoinsTheFamilyOfItsAnswer(): void
    {
        $families = [Validation::class, NotFound::class, Configuration::class, Protocol::class, ContainerFailure::class, Unauthenticated::class, Runtime::class, ResourceExhausted::class];
        $expected = [
            LoginDeniedException::class => [Unauthenticated::class],
            ForeignIdentityException::class => [Configuration::class],
            AccountNotFoundException::class => [Unauthenticated::class],
            LoginContextExpiredException::class => [Unauthenticated::class],
            LoginProviderFailedException::class => [Runtime::class],
            AccountTemporarilyLockedException::class => [Unauthenticated::class],
            AccountPermanentlyLockedException::class => [Unauthenticated::class],
            TokenRevokedException::class => [Unauthenticated::class],
            InvalidMfaCodeException::class => [Unauthenticated::class],
            MfaNotEnrolledException::class => [Unauthenticated::class],
            RateLimitExceededException::class => [Runtime::class, ResourceExhausted::class],
            ProviderNotRegisteredException::class => [Configuration::class],
            InvalidPolicyException::class => [Configuration::class],
            InvalidValueException::class => [Configuration::class],
            UnusableSigningKeyException::class => [Configuration::class],
            PasswordPolicyViolationException::class => [Validation::class],
            BreachedPasswordException::class => [Validation::class],
            BreachCheckUnavailableException::class => [Runtime::class],
        ];

        foreach (self::BLOCKS as [, $classes]) {
            foreach ($classes as $class) {
                $joined = array_values(array_filter($families, static fn(string $family): bool => is_a($class, $family, true)));
                self::assertSame($expected[$class], $joined, $class);
            }
        }
        self::assertSame(30, RateLimitExceededException::login(30)->retryAfterSeconds);
    }
}
