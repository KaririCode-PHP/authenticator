<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\MfaRequiredException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use PHPUnit\Framework\TestCase;

final class LoginExceptionTest extends TestCase
{
    public function testTemporaryLockCarriesTheUnlockInstant(): void
    {
        $until = new \DateTimeImmutable('2027-01-01T10:00:00+00:00');
        $exception = AccountLockedException::temporarily($until);

        self::assertSame($until, $exception->lockedUntil);
        self::assertSame('The account is locked until 2027-01-01T10:00:00+00:00', $exception->getMessage());
    }

    public function testPermanentLockHasNoUnlockInstant(): void
    {
        self::assertNull(AccountLockedException::permanently()->lockedUntil);
    }

    public function testRetryAfterIsAtLeastOneSecond(): void
    {
        self::assertSame(1, RateLimitExceededException::login(0)->retryAfterSeconds);
        self::assertSame(1, RateLimitExceededException::mfa(-5)->retryAfterSeconds);
        self::assertSame(42, RateLimitExceededException::login(42)->retryAfterSeconds);
        self::assertSame('Too many login attempts; retry after 42 s', RateLimitExceededException::login(42)->getMessage());
        self::assertSame('Too many verification attempts; retry after 7 s', RateLimitExceededException::mfa(7)->getMessage());
    }

    public function testPolicyViolationListsTheViolations(): void
    {
        $exception = PasswordPolicyViolationException::violations(['at least 12 characters', 'a digit']);

        self::assertSame(['at least 12 characters', 'a digit'], $exception->violations);
        self::assertSame(['the password appears in a known data breach'], PasswordPolicyViolationException::breached()->violations);
    }

    public function testBreachCheckOutageKeepsItsCause(): void
    {
        $cause = new \LogicException('timeout');
        $exception = PasswordPolicyViolationException::breachCheckUnavailable($cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame(['the password could not be checked; try again later'], $exception->violations);
    }

    public function testProviderFailureKeepsItsCause(): void
    {
        $cause = new \LogicException('store down');
        $exception = LoginFailedException::providerFailed('password', $cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame('Login provider "password" failed', $exception->getMessage());
        self::assertSame('Login provider "ldap" rejected the credentials', LoginFailedException::providerRejected('ldap')->getMessage());
    }

    public function testChallengeTokenTravelsOutsideTheMessage(): void
    {
        $exception = MfaRequiredException::challenge('challenge-token');

        self::assertSame('challenge-token', $exception->challengeToken);
        self::assertSame(MfaRequiredException::CHALLENGE, $exception->getCode());
        self::assertSame('A second factor is required to go on', $exception->getMessage());
    }

    public function testLoginConfigurationMessagesNameTheValue(): void
    {
        self::assertSame('Login provider "ldap" is not registered', ConfigurationException::providerNotRegistered('ldap')->getMessage());
        self::assertSame('PasswordPolicy: too weak', ConfigurationException::invalidPolicy('PasswordPolicy', 'too weak')->getMessage());
        self::assertSame('UserAccount: empty', ConfigurationException::invalidValue('UserAccount', 'empty')->getMessage());
    }
}
