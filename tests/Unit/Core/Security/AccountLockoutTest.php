<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Security\CredentialStuffingDetector;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\InMemoryRateLimiter;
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
        $store = new class implements \KaririCode\Authenticator\Contract\CounterStore {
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
