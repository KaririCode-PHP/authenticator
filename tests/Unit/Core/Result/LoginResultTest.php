<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Result;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\AccountPermanentlyLockedException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginResultTest extends TestCase
{
    #[Test]
    public function successCarriesTheIdentityAndItsLevel(): void
    {
        $identity = new Identity('u-42', AuthenticationScheme::Password);
        $result = LoginResult::succeeded($identity);

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame($identity, $result->identity);
        self::assertNull($result->failure);
        self::assertNull($result->challengeToken);
        self::assertSame(AuthenticationLevel::Password, $result->level);
        self::assertTrue($result->isSuccess());
        self::assertTrue($result->satisfies(AuthenticationLevel::Password));
        self::assertFalse($result->satisfies(AuthenticationLevel::Mfa));
        self::assertTrue(LoginResult::succeeded($identity, AuthenticationLevel::Mfa)->satisfies(AuthenticationLevel::Mfa));
    }

    #[Test]
    public function pendingSecondFactorCarriesOnlyTheChallenge(): void
    {
        $result = LoginResult::mfaRequired('challenge');

        self::assertSame(LoginStatus::MfaRequired, $result->status);
        self::assertSame('challenge', $result->challengeToken);
        self::assertNull($result->identity);
        self::assertNull($result->failure);
        self::assertSame(AuthenticationLevel::Anonymous, $result->level);
        self::assertFalse($result->isSuccess());
        self::assertFalse($result->satisfies(AuthenticationLevel::Anonymous));
        self::assertSame('[REDACTED]', $result->__debugInfo()['challengeToken']);
    }

    #[Test]
    public function failuresCarryTheirReasonAndNoIdentity(): void
    {
        $lock = AccountPermanentlyLockedException::untilUnlocked();
        $limit = RateLimitExceededException::login(10);
        $failure = LoginDeniedException::invalidCredentials();
        $outage = LoginProviderFailedException::unavailable('password', new \LogicException('down'));

        $results = [
            [LoginResult::failed($failure), LoginStatus::Failed, $failure],
            [LoginResult::accountLocked($lock), LoginStatus::AccountLocked, $lock],
            [LoginResult::rateLimited($limit), LoginStatus::RateLimited, $limit],
            [LoginResult::providerUnavailable($outage), LoginStatus::ProviderUnavailable, $outage],
        ];

        foreach ($results as [$result, $status, $reason]) {
            self::assertSame($status, $result->status);
            self::assertSame($reason, $result->failure);
            self::assertNull($result->identity);
            self::assertNull($result->challengeToken);
            self::assertSame(AuthenticationLevel::Anonymous, $result->level);
            self::assertFalse($result->isSuccess());
        }
    }

    #[Test]
    public function dumpNamesTheStatusAndLevel(): void
    {
        $failure = LoginDeniedException::invalidCredentials();
        $dump = LoginResult::failed($failure)->__debugInfo();

        self::assertSame('Failed', $dump['status']);
        self::assertSame('Anonymous', $dump['level']);
        self::assertNull($dump['challengeToken']);
        self::assertNull($dump['identity']);
        self::assertSame($failure, $dump['failure']);
    }
}
