<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\MfaFailedException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use KaririCode\Authenticator\Exception\TokenRevokedException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\ContainerFailure;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Protocol;
use KaririCode\Contract\Exception\ResourceExhausted;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The login layer's codes (ADR-012): AU 8800–8899, ten codes per exception,
 * the codes ADR-010 moved from 7010–7109 shifted by 1790; 8880–8889 belong
 * to ConfigurationException.
 */
final class LoginErrorCodeTest extends TestCase
{
    /** Each login exception and the first code of its block. */
    private const array BLOCKS = [
        LoginFailedException::class => 8800,
        AccountLockedException::class => 8810,
        TokenRevokedException::class => 8830,
        MfaFailedException::class => 8860,
        RateLimitExceededException::class => 8870,
        PasswordPolicyViolationException::class => 8890,
    ];

    #[Test]
    public function eachExceptionKeepsItsCodesInsideItsBlock(): void
    {
        foreach (self::BLOCKS as $class => $first) {
            $codes = (new \ReflectionClass($class))->getConstants();

            self::assertNotSame([], $codes, $class);
            self::assertSame(array_values($codes), array_values(array_unique($codes)), $class);
            foreach ($codes as $name => $code) {
                self::assertIsInt($code, "{$class}::{$name}");
                self::assertGreaterThanOrEqual($first, $code, "{$class}::{$name}");
                self::assertLessThanOrEqual($first + 9, $code, "{$class}::{$name}");
            }
        }
    }

    #[Test]
    public function factoriesUseTheirDeclaredCodes(): void
    {
        $previous = new \LogicException('store down');
        $cases = [
            [LoginFailedException::INVALID_CREDENTIALS, LoginFailedException::invalidCredentials()],
            [LoginFailedException::PROVIDER_REJECTED, LoginFailedException::providerRejected('password')],
            [LoginFailedException::ACCOUNT_NOT_FOUND, LoginFailedException::accountNotFound()],
            [LoginFailedException::CONTEXT_EXPIRED, LoginFailedException::contextExpired()],
            [LoginFailedException::PROVIDER_FAILED, LoginFailedException::providerFailed('password', $previous)],
            [AccountLockedException::TEMPORARILY, AccountLockedException::temporarily(new \DateTimeImmutable('@1800000000'))],
            [AccountLockedException::PERMANENTLY, AccountLockedException::permanently()],
            [TokenRevokedException::REFRESH_REUSE, TokenRevokedException::refreshReuse()],
            [MfaFailedException::INVALID_CODE, MfaFailedException::invalidCode()],
            [MfaFailedException::NOT_ENROLLED, MfaFailedException::notEnrolled()],
            [RateLimitExceededException::LOGIN, RateLimitExceededException::login(30)],
            [PasswordPolicyViolationException::VIOLATIONS, PasswordPolicyViolationException::violations(['too short'])],
            [PasswordPolicyViolationException::BREACHED, PasswordPolicyViolationException::breached()],
            [PasswordPolicyViolationException::BREACH_CHECK_UNAVAILABLE, PasswordPolicyViolationException::breachCheckUnavailable($previous)],
        ];

        $declared = 0;
        foreach (array_keys(self::BLOCKS) as $class) {
            $declared += count((new \ReflectionClass($class))->getConstants());
        }

        self::assertCount($declared, $cases, 'every code has a factory case');
        foreach ($cases as [$code, $exception]) {
            self::assertSame($code, $exception->getCode());
            self::assertInstanceOf(AuthenticatorException::class, $exception);
        }
    }

    #[Test]
    public function codesAreUniqueAcrossBothLayers(): void
    {
        $codes = array_values((new \ReflectionClass(ConfigurationException::class))->getConstants());
        foreach (array_keys(self::BLOCKS) as $class) {
            $codes = [...$codes, ...array_values((new \ReflectionClass($class))->getConstants())];
        }

        self::assertSame($codes, array_values(array_unique($codes)));
    }

    /** ADR-013: the families of kariricode/contract 2.14 give the login failures their answer at an edge. */
    #[Test]
    public function eachLoginFailureJoinsTheFamilyOfItsAnswer(): void
    {
        $families = [Validation::class, NotFound::class, Configuration::class, Protocol::class, ContainerFailure::class, Unauthenticated::class, ResourceExhausted::class];
        $expected = [
            LoginFailedException::class => [Unauthenticated::class],
            AccountLockedException::class => [Unauthenticated::class],
            TokenRevokedException::class => [Unauthenticated::class],
            MfaFailedException::class => [Unauthenticated::class],
            RateLimitExceededException::class => [ResourceExhausted::class],
            PasswordPolicyViolationException::class => [Validation::class],
        ];

        foreach (array_keys(self::BLOCKS) as $class) {
            $joined = array_values(array_filter($families, static fn(string $family): bool => is_a($class, $family, true)));

            self::assertSame($expected[$class], $joined, $class);
        }

        self::assertTrue((new \ReflectionClass(RateLimitExceededException::class))->implementsInterface(Runtime::class), 'ResourceExhausted is a Runtime subfamily');
        self::assertSame(30, RateLimitExceededException::login(30)->retryAfterSeconds);
    }
}
