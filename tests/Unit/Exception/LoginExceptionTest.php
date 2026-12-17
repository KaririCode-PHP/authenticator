<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginExceptionTest extends TestCase
{
    #[Test]
    public function temporaryLockCarriesTheUnlockInstant(): void
    {
        $until = new \DateTimeImmutable('2027-01-01T10:00:00+00:00');
        $exception = AccountLockedException::temporarily($until);

        self::assertSame($until, $exception->lockedUntil);
        self::assertSame('The account is locked until 2027-01-01T10:00:00+00:00', $exception->getMessage());
    }

    #[Test]
    public function permanentLockHasNoUnlockInstant(): void
    {
        self::assertNull(AccountLockedException::permanently()->lockedUntil);
    }

    #[Test]
    public function retryAfterIsAtLeastOneSecond(): void
    {
        self::assertSame(1, RateLimitExceededException::login(0)->retryAfterSeconds);
        self::assertSame(1, RateLimitExceededException::login(-5)->retryAfterSeconds);
        self::assertSame(42, RateLimitExceededException::login(42)->retryAfterSeconds);
        self::assertSame('Too many login attempts; retry after 42 s', RateLimitExceededException::login(42)->getMessage());
    }

    #[Test]
    public function policyViolationListsTheViolations(): void
    {
        $exception = PasswordPolicyViolationException::violations(['at least 12 characters', 'a digit']);

        self::assertSame(['at least 12 characters', 'a digit'], $exception->violations);
        self::assertSame(['the password appears in a known data breach'], PasswordPolicyViolationException::breached()->violations);
    }

    #[Test]
    public function breachCheckOutageKeepsItsCause(): void
    {
        $cause = new \LogicException('timeout');
        $exception = PasswordPolicyViolationException::breachCheckUnavailable($cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame(['the password could not be checked; try again later'], $exception->violations);
    }

    #[Test]
    public function providerFailureKeepsItsCause(): void
    {
        $cause = new \LogicException('store down');
        $exception = LoginFailedException::providerFailed('password', $cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame(['The login provider failed', 'password'], [$exception->getMessage(), $exception->provider]);
        self::assertSame(['The login provider rejected the credentials', 'ldap'], [LoginFailedException::providerRejected('ldap')->getMessage(), LoginFailedException::providerRejected('ldap')->provider]);
    }

    #[Test]
    public function loginConfigurationNamesTheProviderAsData(): void
    {
        self::assertSame(['The requested login provider is not registered', 'ldap'], [ConfigurationException::providerNotRegistered('ldap')->getMessage(), ConfigurationException::providerNotRegistered('ldap')->provider]);
        self::assertSame('PasswordPolicy: too weak', ConfigurationException::invalidPolicy('PasswordPolicy', 'too weak')->getMessage());
        self::assertSame('UserAccount: empty', ConfigurationException::invalidValue('UserAccount', 'empty')->getMessage());
    }
}
