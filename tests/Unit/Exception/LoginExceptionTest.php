<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Exception\AccountPermanentlyLockedException;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use KaririCode\Authenticator\Exception\BreachedPasswordException;
use KaririCode\Authenticator\Exception\ForeignIdentityException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\PasswordRejectedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginExceptionTest extends TestCase
{
    #[Test]
    public function temporaryLockCarriesTheUnlockInstant(): void
    {
        $until = new \DateTimeImmutable('2027-01-01T10:00:00+00:00');
        $exception = AccountTemporarilyLockedException::until($until);

        self::assertSame($until, $exception->lockedUntil);
        self::assertSame('The account is locked until 2027-01-01T10:00:00+00:00', $exception->getMessage());
    }

    #[Test]
    public function permanentLockHasNoUnlockInstant(): void
    {
        self::assertNull(AccountPermanentlyLockedException::untilUnlocked()->lockedUntil);
    }

    #[Test]
    public function retryAfterIsAtLeastOneSecond(): void
    {
        self::assertSame(1, RateLimitExceededException::login(0)->retryAfterSeconds);
        self::assertSame(1, RateLimitExceededException::login(-5)->retryAfterSeconds);
        self::assertSame(42, RateLimitExceededException::login(42)->retryAfterSeconds);
        self::assertSame('Too many login attempts; retry after 42 s', RateLimitExceededException::login(42)->getMessage());
        self::assertSame([1, 'Too many login attempts at once; retry after 1 s'], [RateLimitExceededException::atOnce()->retryAfterSeconds, RateLimitExceededException::atOnce()->getMessage()]);
    }

    #[Test]
    public function policyViolationListsTheViolations(): void
    {
        $exception = PasswordPolicyViolationException::violations(['at least 12 characters', 'a digit']);

        self::assertSame(['at least 12 characters', 'a digit'], $exception->violations);
        self::assertSame(['the password appears in a known data breach'], BreachedPasswordException::found()->violations);
    }

    #[Test]
    public function aCatchOfTheCategoryTakesEveryRefusedPassword(): void
    {
        $refusals = [PasswordPolicyViolationException::violations(['a digit']), BreachedPasswordException::found(), BreachCheckUnavailableException::checkerFailed()];

        foreach ($refusals as $refusal) {
            self::assertInstanceOf(PasswordRejectedException::class, $refusal);
            self::assertNotSame([], $refusal->violations);
        }
    }

    #[Test]
    public function breachCheckOutageKeepsItsCause(): void
    {
        $cause = new \LogicException('timeout');
        $exception = BreachCheckUnavailableException::checkerFailed($cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame(['the password could not be checked; try again later'], $exception->violations);
    }

    #[Test]
    public function providerFailureKeepsItsCause(): void
    {
        $cause = new \LogicException('store down');
        $exception = LoginProviderFailedException::unavailable('password', $cause);

        self::assertSame($cause, $exception->getPrevious());
        self::assertSame(['The login provider failed', 'password'], [$exception->getMessage(), $exception->provider]);
        self::assertSame(['The login provider answered with the identity of another provider', 'ldap'], [ForeignIdentityException::returnedBy('ldap')->getMessage(), ForeignIdentityException::returnedBy('ldap')->provider]);
    }

    #[Test]
    public function loginConfigurationNamesTheProviderAsData(): void
    {
        self::assertSame(['The requested login provider is not registered', 'ldap'], [ProviderNotRegisteredException::named('ldap')->getMessage(), ProviderNotRegisteredException::named('ldap')->provider]);
    }
}
