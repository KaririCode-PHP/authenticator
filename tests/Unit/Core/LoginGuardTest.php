<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\LoginGuard;
use KaririCode\Authenticator\Core\ProviderRegistry;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Security\CredentialStuffingDetector;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\FixedLoginProvider;
use KaririCode\Authenticator\Tests\Fixture\InMemoryRateLimiter;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\LockoutPolicy;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginGuardTest extends TestCase
{
    private const string IP = '203.0.113.7';

    private InMemoryRateLimiter $addresses;

    private InMemoryRateLimiter $principals;

    private AccountLockout $lockout;

    protected function setUp(): void
    {
        $clock = new SteppingClock(1_800_000_000);
        $this->addresses = new InMemoryRateLimiter(10);
        $this->principals = new InMemoryRateLimiter(10);
        $this->lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 3), $clock);
    }

    #[Test]
    public function freshAttemptGoesThrough(): void
    {
        self::assertNull($this->guard()->refusal('ana@example.com', self::IP));
    }

    #[Test]
    #[Group('fail-closed')]
    public function exhaustedAddressRefusesFirst(): void
    {
        $guard = new LoginGuard(new InMemoryRateLimiter(0), $this->principals, $this->lockout);

        self::assertRateLimited($guard->refusal('ana@example.com', self::IP));
        self::assertNull($guard->refusal('ana@example.com', ''), 'no address, no address check');
    }

    #[Test]
    #[Group('fail-closed')]
    public function exhaustedPrincipalRefuses(): void
    {
        self::assertRateLimited((new LoginGuard($this->addresses, new InMemoryRateLimiter(0), $this->lockout))->refusal('ana@example.com', self::IP));
    }

    #[Test]
    #[Group('fail-closed')]
    public function suspectedStuffingRefuses(): void
    {
        $detector = new CredentialStuffingDetector(new InMemoryRateLimiter(1), new InMemoryRateLimiter(1));
        $guard = new LoginGuard($this->addresses, $this->principals, $this->lockout, $detector);

        $guard->failed('ana@example.com', self::IP, self::failure());

        self::assertRateLimited($guard->refusal('bob@example.com', self::IP));
        self::assertNull($guard->refusal('bob@example.com', '198.51.100.1'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function lockedAccountIsRefusedUntilTheLockEnds(): void
    {
        $guard = $this->guard();
        $guard->failed('ana@example.com', self::IP, self::failure());
        $guard->failed('ana@example.com', self::IP, self::failure());
        $locked = $guard->failed('ana@example.com', self::IP, self::failure());

        self::assertSame(LoginStatus::AccountLocked, $locked->status);
        $refusal = $guard->refusal('ana@example.com', self::IP);
        self::assertNotNull($refusal);
        self::assertSame(LoginStatus::AccountLocked, $refusal->status);
        self::assertInstanceOf(AccountLockedException::class, $refusal->failure);
        self::assertSame(AccountTemporarilyLockedException::CODE, $refusal->failure->getCode());
        self::assertEquals($this->lockout->lockedUntil('ana@example.com'), $refusal->failure->lockedUntil);
    }

    #[Test]
    public function failureChargesTheAddressAndThePrincipalByDigest(): void
    {
        $failure = self::failure();

        self::assertSame($failure, $this->guard()->failed('ana@example.com', self::IP, $failure));
        self::assertSame(['auth.login.address.' . hash('sha256', self::IP) => 1], $this->addresses->used);
        self::assertSame(['auth.login.principal.' . hash('sha256', 'ana@example.com') => 1], $this->principals->used);
    }

    #[Test]
    public function failureWithoutAnAddressChargesThePrincipalOnly(): void
    {
        $pairs = new InMemoryRateLimiter(5);
        $guard = new LoginGuard($this->addresses, $this->principals, $this->lockout, new CredentialStuffingDetector($pairs, new InMemoryRateLimiter(5)));

        $guard->failed('ana@example.com', '', self::failure());

        self::assertSame([], $this->addresses->used);
        self::assertSame([], $pairs->used);
        self::assertCount(1, $this->principals->used);
    }

    #[Test]
    public function successClearsThePrincipalButNotTheAddress(): void
    {
        $guard = $this->guard();
        $guard->failed('ana@example.com', self::IP, self::failure());
        $guard->failed('ana@example.com', self::IP, self::failure());

        $guard->succeeded('ana@example.com');
        $guard->failed('ana@example.com', self::IP, self::failure());

        self::assertSame(1, $this->principals->used['auth.login.principal.' . hash('sha256', 'ana@example.com')]);
        self::assertSame(3, $this->addresses->used['auth.login.address.' . hash('sha256', self::IP)]);
        self::assertNull($this->lockout->lockedUntil('ana@example.com'), 'the success reset the lockout count');
    }

    #[Test]
    public function anAttemptRecordsTheOutcomeOfItsCheck(): void
    {
        $guard = $this->guard();
        $failure = self::failure();

        self::assertSame($failure, $guard->attempt('ana@example.com', self::IP, static fn(): LoginResult => $failure));
        self::assertSame([1, 1], [count($this->addresses->used), count($this->principals->used)]);

        $down = LoginResult::providerUnavailable(LoginProviderFailedException::unavailable('ldap', new \RuntimeException('down')));
        self::assertSame($down, $guard->attempt('ana@example.com', self::IP, static fn(): LoginResult => $down));
        self::assertSame([1], array_values($this->principals->used), 'a provider that is down is nobody\'s failure');

        $right = LoginResult::succeeded(new Identity('u-1', AuthenticationScheme::Password));
        self::assertSame($right, $guard->attempt('ana@example.com', self::IP, static fn(): LoginResult => $right));
        self::assertSame([1, 0], [count($this->addresses->used), count($this->principals->used)]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aRefusedAttemptChecksNothing(): void
    {
        $guard = new LoginGuard($this->addresses, new InMemoryRateLimiter(0), $this->lockout);

        self::assertRateLimited($guard->attempt('ana@example.com', self::IP, static fn(): never => self::fail('the credential was checked')));
    }

    /** A policy of your own that does not reserve is asked before the check and told after it, as ever. */
    #[Test]
    public function aPolicyWithoutReservationsIsAskedBeforeAndToldAfter(): void
    {
        $policy = $this->createMock(AccountLockoutPolicy::class);
        $policy->expects(self::once())->method('lockedUntil')->with('ana@example.com')->willReturn(null);
        $policy->expects(self::once())->method('recordFailure')->with('ana@example.com')->willReturn(null);
        $failure = self::failure();

        self::assertSame($failure, (new LoginGuard($this->addresses, $this->principals, $policy))->attempt('ana@example.com', self::IP, static fn(): LoginResult => $failure));
    }

    #[Test]
    public function registryFindsProvidersByKeyAndRefusesDuplicates(): void
    {
        $password = new FixedLoginProvider('password', self::failure());
        $registry = new ProviderRegistry($password, new FixedLoginProvider('ldap', self::failure()));

        self::assertSame($password, $registry->find('password'));
        self::assertNull($registry->find('radius'));

        $this->expectException(InvalidValueException::class);
        $this->expectExceptionCode(InvalidValueException::CODE);
        $this->expectExceptionMessage('ProviderRegistry: two providers serve the same key');

        new ProviderRegistry($password, new FixedLoginProvider('password', self::failure()));
    }

    private function guard(): LoginGuard
    {
        return new LoginGuard($this->addresses, $this->principals, $this->lockout);
    }

    private static function assertRateLimited(?LoginResult $result): void
    {
        self::assertNotNull($result);
        self::assertSame(LoginStatus::RateLimited, $result->status);
        self::assertInstanceOf(RateLimitExceededException::class, $result->failure);
        self::assertSame(RateLimitExceededException::CODE, $result->failure->getCode());
        self::assertSame(60, $result->failure->retryAfterSeconds);
    }

    private static function failure(): LoginResult
    {
        return LoginResult::failed(LoginDeniedException::invalidCredentials());
    }

    /** ADR-016: a host that walks through its own /64 meets one limit. */
    #[Test]
    #[Group('fail-closed')]
    public function anIpv6HostIsThrottledByItsNetwork(): void
    {
        $guard = new LoginGuard(new InMemoryRateLimiter(2), $this->principals, $this->lockout, new CredentialStuffingDetector(new InMemoryRateLimiter(1), new InMemoryRateLimiter(10)));
        $failure = LoginResult::failed(LoginDeniedException::invalidCredentials());

        $guard->failed('ana@example.com', '2001:db8:1:2::1', $failure);
        $guard->failed('bia@example.com', '2001:db8:1:2:ffff::2', $failure);

        self::assertRateLimited($guard->refusal('caio@example.com', '2001:db8:1:2:abcd::3'));
        self::assertNull($guard->refusal('caio@example.com', '2001:db8:1:3::1'), 'the next network is another client');
    }

    #[Test]
    public function stuffingIsCountedByTheIpv6Network(): void
    {
        $detector = new CredentialStuffingDetector(new InMemoryRateLimiter(1), new InMemoryRateLimiter(2));
        $detector->recordAttempt('2001:db8:1:2::1', 'ana');
        $detector->recordAttempt('2001:db8:1:2::2', 'ana');
        self::assertFalse($detector->isSuspicious('2001:db8:1:2::9'), 'one principal counts once');

        $detector->recordAttempt('2001:db8:1:2::3', 'bia');
        self::assertTrue($detector->isSuspicious('2001:db8:1:2::9'));
    }
}
