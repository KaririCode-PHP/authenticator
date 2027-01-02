<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Security\CredentialStuffingDetector;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\InMemoryRateLimiter;
use KaririCode\Authenticator\Tests\Fixture\InterruptedCounterStoreFixture;
use KaririCode\Authenticator\Tests\Fixture\RecordingCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\LockoutPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class AccountLockoutTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    // ── LockoutPolicy ────────────────────────────────────────────────────

    #[Test]
    public function defaultsLockAfterFiveFailuresForUpToAnHour(): void
    {
        $policy = new LockoutPolicy();

        self::assertSame([5, 2, 3600, 86400], [$policy->threshold, $policy->base, $policy->maxLockSeconds, $policy->windowSeconds]);
    }

    /**
     * @return iterable<string, array{int, int, int, int}>
     */
    public static function lockLengths(): iterable
    {
        yield 'below the threshold' => [5, 2, 4, 0];
        yield 'at the threshold' => [5, 2, 5, 1];
        yield 'one past' => [5, 2, 6, 2];
        yield 'two past' => [5, 2, 7, 4];
        yield 'base three' => [5, 3, 7, 9];
        yield 'capped' => [5, 2, 17, 3600];
        yield 'far past the cap' => [5, 2, 100000, 3600];
    }

    #[DataProvider('lockLengths')]
    #[Test]
    public function lockGrowsExponentiallyUpToTheCap(int $threshold, int $base, int $failures, int $seconds): void
    {
        self::assertSame($seconds, (new LockoutPolicy($threshold, $base))->lockSeconds($failures));
    }

    /**
     * @return iterable<string, array{int, int, int, int, string}>
     */
    public static function invalidPolicies(): iterable
    {
        yield 'threshold' => [0, 2, 3600, 86400, 'the threshold must be at least 1'];
        yield 'base' => [5, 1, 3600, 86400, 'the base must be at least 2'];
        yield 'maximum lock' => [5, 2, 59, 86400, 'the maximum lock (s) must be at least 60'];
        yield 'window' => [5, 2, 3600, 59, 'the window (s) must be at least 60'];
    }

    #[DataProvider('invalidPolicies')]
    #[Test]
    public function policyValuesHaveFloors(int $threshold, int $base, int $max, int $window, string $problem): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('LockoutPolicy: ' . $problem);

        new LockoutPolicy($threshold, $base, $max, $window);
    }

    #[Test]
    public function floorsThemselvesAreAccepted(): void
    {
        $policy = new LockoutPolicy(1, 2, 60, 60);

        self::assertSame(60, $policy->lockSeconds(50));
    }

    // ── AccountLockout ───────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function accountLocksAtTheThresholdAndUnlocksWhenTheLockEnds(): void
    {
        $clock = new SteppingClock(self::NOW);
        $lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 3), $clock);

        self::assertNull($lockout->recordFailure('ana'));
        self::assertNull($lockout->recordFailure('ana'));
        self::assertNull($lockout->lockedUntil('ana'));

        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 1)), $lockout->recordFailure('ana'));
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 1)), $lockout->lockedUntil('ana'));
        self::assertNull($lockout->lockedUntil('bob'));

        $clock->advance(1);
        self::assertNull($lockout->lockedUntil('ana'));
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 3)), $lockout->recordFailure('ana'), 'the fourth failure locks for 2 s');
    }

    #[Test]
    public function resetForgetsFailuresAndLock(): void
    {
        $clock = new SteppingClock(self::NOW);
        $lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 1), $clock);
        $lockout->recordFailure('ana');
        $lockout->reset('ana');

        self::assertNull($lockout->lockedUntil('ana'));
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 1)), $lockout->recordFailure('ana'), 'the count started over');
    }

    #[Test]
    public function failuresAreForgottenAfterTheWindow(): void
    {
        $clock = new SteppingClock(self::NOW);
        $lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 2, windowSeconds: 60), $clock);
        $lockout->recordFailure('ana');
        $clock->advance(60);

        self::assertNull($lockout->recordFailure('ana'));
    }

    #[Test]
    public function storeNeverSeesThePrincipal(): void
    {
        $store = new RecordingCounterStore(new SteppingClock(self::NOW));
        $lockout = new AccountLockout($store, new LockoutPolicy(threshold: 1), new SteppingClock(self::NOW));
        $lockout->recordFailure('ana@example.com');
        $lockout->lockedUntil('ana@example.com');
        $lockout->reset('ana@example.com');

        $hash = hash('sha256', 'ana@example.com');
        self::assertSame(
            ["auth.lockout.failures.{$hash}", "auth.lockout.lock.{$hash}", "auth.lockout.lock.{$hash}", "auth.lockout.failures.{$hash}", "auth.lockout.lock.{$hash}"],
            $store->keys,
        );
    }

    #[Test]
    public function lockEndingNowIsOver(): void
    {
        $store = new class implements CounterStore {
            public function increment(string $key, int $by, int $ttlSeconds): int
            {
                return 0;
            }

            public function get(string $key): int
            {
                return 1_800_000_000;
            }

            public function put(string $key, int $value, int $ttlSeconds): void {}

            public function delete(string $key): void {}
        };

        self::assertNull((new AccountLockout($store, clock: new SteppingClock(self::NOW)))->lockedUntil('ana'));
        self::assertNotNull((new AccountLockout($store, clock: new SteppingClock(self::NOW - 1)))->lockedUntil('ana'));
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1, maxLockSeconds: 60));
        $until = $lockout->recordFailure('ana');

        self::assertNotNull($until);
        self::assertEquals($until, $lockout->lockedUntil('ana'));
    }

    // ── Attempts at once ─────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function anAccountHasAsManyChecksAtOnceAsFailuresLeft(): void
    {
        $clock = new SteppingClock(self::NOW);
        $lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 3), $clock);

        self::assertSame(3, self::checkedAtOnce($lockout, 10));
        self::assertSame(3, self::checkedAtOnce($lockout, 10), 'a check that recorded no failure gives its place back');

        $lockout->recordFailure('ana');
        self::assertSame(2, self::checkedAtOnce($lockout, 10));

        $lockout->recordFailure('ana');
        $lockout->recordFailure('ana');
        self::assertSame(0, self::checkedAtOnce($lockout, 10), 'locked');
        self::assertSame(3, self::checkedAtOnce($lockout, 10, 'bob'));

        $clock->advance(1);
        self::assertSame(1, self::checkedAtOnce($lockout, 10), 'one by one behind the threshold');
    }

    /** The other attempt runs, from its start to its end, before each call that this one makes to the store. */
    #[Test]
    #[Group('fail-closed')]
    public function twoAttemptsNeverShareTheLastCheckInWhateverOrderTheyRun(): void
    {
        $before = 0;
        do {
            $clock = new SteppingClock(self::NOW);
            $store = new InMemoryCounterStore($clock);
            $policy = new LockoutPolicy(threshold: 3);
            $other = new AccountLockout($store, $policy, $clock);
            $other->recordFailure('ana');
            $other->recordFailure('ana');
            $checks = 0;
            $interrupted = new InterruptedCounterStoreFixture($store, ++$before, static function () use ($other, &$checks): void {
                self::wrongAttempt($other, $checks);
            });

            self::wrongAttempt(new AccountLockout($interrupted, $policy, $clock), $checks);

            self::assertSame(1, $checks, "the other attempt ran before call {$before}");
            self::assertNotNull($other->lockedUntil('ana'));
        } while ($interrupted->calls >= $before);

        self::assertGreaterThan(5, $before);
    }

    #[Test]
    public function aCheckThatAProcessDidNotLiveToEndIsForgottenAfterAMinute(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new InMemoryCounterStore($clock);
        $store->increment('auth.lockout.checks.' . hash('sha256', 'ana'), 1, 60);
        $lockout = new AccountLockout($store, new LockoutPolicy(threshold: 1), $clock);

        self::assertSame(0, self::checkedAtOnce($lockout, 1));
        $clock->advance(59);
        self::assertSame(0, self::checkedAtOnce($lockout, 1));
        $clock->advance(1);
        self::assertSame(1, self::checkedAtOnce($lockout, 1), 'the refusals did not renew it');
    }

    #[Test]
    #[Group('fail-closed')]
    public function aCheckThatOutlivesItsReservationMakesRoomForNoOther(): void
    {
        $clock = new SteppingClock(self::NOW);
        $lockout = new AccountLockout(new InMemoryCounterStore($clock), new LockoutPolicy(threshold: 1), $clock);

        $lockout->attempt('ana', static function () use ($clock): LoginResult {
            $clock->advance(60);

            return self::refused();
        });

        self::assertSame(1, self::checkedAtOnce($lockout, 10));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aCheckThatThrowsGivesItsPlaceBack(): void
    {
        $lockout = new AccountLockout(new InMemoryCounterStore(), new LockoutPolicy(threshold: 1));

        try {
            $lockout->attempt('ana', static fn(): never => throw new \RuntimeException('connection lost'));
            self::fail('expected the failure of the check');
        } catch (\RuntimeException $failure) {
            self::assertSame('connection lost', $failure->getMessage());
        }

        self::assertSame(1, self::checkedAtOnce($lockout, 10));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aStoreThatCountsNothingLetsNothingBeChecked(): void
    {
        $store = $this->createMock(CounterStore::class);
        $store->expects(self::once())->method('increment')->willReturn(0);

        self::assertSame(0, self::checkedAtOnce(new AccountLockout($store), 1));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aStoreThatFailsStopsTheAttemptBeforeTheCheck(): void
    {
        $store = $this->createStub(CounterStore::class);
        $store->method('increment')->willThrowException(new \RuntimeException('connection lost'));
        $this->expectExceptionMessage('connection lost');

        (new AccountLockout($store))->attempt('ana', static fn(): never => self::fail('the credential was checked'));
    }

    #[Test]
    public function theStoreNeverSeesThePrincipalOfAnAttempt(): void
    {
        $store = new RecordingCounterStore(new SteppingClock(self::NOW));
        self::checkedAtOnce(new AccountLockout($store), 1, 'ana@example.com');

        $digest = hash('sha256', 'ana@example.com');
        self::assertSame([], array_diff($store->keys, ["auth.lockout.checks.{$digest}", "auth.lockout.failures.{$digest}", "auth.lockout.lock.{$digest}"]));
    }

    /** How many of $attempts for the account are checked when each starts while the one before is checked. */
    private static function checkedAtOnce(AccountLockout $lockout, int $attempts, string $account = 'ana'): int
    {
        $checked = 0;
        $check = static function () use (&$check, &$checked, &$attempts, $lockout, $account): LoginResult {
            ++$checked;
            while (--$attempts > 0) {
                $lockout->attempt($account, $check);
            }

            return self::refused();
        };
        $lockout->attempt($account, $check);

        return $checked;
    }

    private static function wrongAttempt(AccountLockout $lockout, int &$checks): void
    {
        $lockout->attempt('ana', static function () use ($lockout, &$checks): LoginResult {
            ++$checks;
            $lockout->recordFailure('ana');

            return self::refused();
        });
    }

    private static function refused(): LoginResult
    {
        return LoginResult::failed(LoginDeniedException::invalidCredentials());
    }

    // ── CredentialStuffingDetector ───────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function manyDistinctPrincipalsFromOneAddressAreSuspicious(): void
    {
        $distinct = new InMemoryRateLimiter(3);
        $detector = new CredentialStuffingDetector(new InMemoryRateLimiter(1), $distinct);

        $detector->recordAttempt('203.0.113.9', 'ana');
        $detector->recordAttempt('203.0.113.9', 'ana');
        $detector->recordAttempt('203.0.113.9', 'bob');
        self::assertFalse($detector->isSuspicious('203.0.113.9'), 'a repeated principal counts once');

        $detector->recordAttempt('203.0.113.9', 'cid');
        self::assertTrue($detector->isSuspicious('203.0.113.9'));
        self::assertFalse($detector->isSuspicious('198.51.100.1'));

        $detector->reset('203.0.113.9');
        self::assertFalse($detector->isSuspicious('203.0.113.9'));
        self::assertArrayNotHasKey('auth.stuffing.address.' . hash('sha256', '203.0.113.9'), $distinct->used);
    }

    #[Test]
    public function emptyAddressIsNeverCountedOrFlagged(): void
    {
        $pairs = new InMemoryRateLimiter(1);
        $distinct = new InMemoryRateLimiter(1);
        $detector = new CredentialStuffingDetector($pairs, $distinct);

        $detector->recordAttempt('', 'ana');
        $detector->recordAttempt('', 'bob');
        $detector->reset('');

        self::assertSame([], $pairs->used);
        self::assertSame([], $distinct->used);
        self::assertFalse($detector->isSuspicious(''));
    }

    #[Test]
    #[Group('fail-closed')]
    public function verdictIsARateLimitDecision(): void
    {
        $detector = new CredentialStuffingDetector(new InMemoryRateLimiter(1), new InMemoryRateLimiter(1));

        self::assertNull($detector->decision(''));
        self::assertTrue($detector->decision('203.0.113.9')?->allowed);

        $detector->recordAttempt('203.0.113.9', 'ana');
        $verdict = $detector->decision('203.0.113.9');
        self::assertNotNull($verdict);
        self::assertFalse($verdict->allowed);
        self::assertSame(60, $verdict->retryAfter);
    }

    #[Test]
    public function rateLimiterKeysHoldNoAddressOrPrincipal(): void
    {
        $pairs = new InMemoryRateLimiter(1);
        $distinct = new InMemoryRateLimiter(5);
        (new CredentialStuffingDetector($pairs, $distinct))->recordAttempt('203.0.113.9', 'ana@example.com');

        self::assertSame(['auth.stuffing.pair.' . hash('sha256', "203.0.113.9\0ana@example.com")], array_keys($pairs->used));
        self::assertSame(['auth.stuffing.address.' . hash('sha256', '203.0.113.9')], array_keys($distinct->used));
    }
}
