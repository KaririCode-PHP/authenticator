<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\RedisCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class CounterStoreTest extends TestCase
{
    // ── InMemoryCounterStore ─────────────────────────────────────────────

    #[Test]
    public function countersAddUpAndReadBack(): void
    {
        $store = new InMemoryCounterStore(new SteppingClock(1_000));

        self::assertSame(0, $store->get('k'));
        self::assertSame(1, $store->increment('k', 1, 60));
        self::assertSame(4, $store->increment('k', 3, 60));
        self::assertSame(4, $store->get('k'));
        self::assertSame(0, $store->get('other'));
    }

    #[Test]
    public function keyExpiresWhenItsLifetimeEnds(): void
    {
        $clock = new SteppingClock(1_000);
        $store = new InMemoryCounterStore($clock);
        $store->increment('k', 5, 10);

        $clock->advance(9);
        self::assertSame(5, $store->get('k'));
        $clock->advance(1);
        self::assertSame(0, $store->get('k'));
        self::assertSame(1, $store->increment('k', 1, 10), 'an expired counter starts over');
    }

    #[Test]
    public function everyIncrementRenewsTheLifetime(): void
    {
        $clock = new SteppingClock(1_000);
        $store = new InMemoryCounterStore($clock);
        $store->increment('k', 1, 10);
        $clock->advance(8);
        $store->increment('k', 1, 10);
        $clock->advance(8);

        self::assertSame(2, $store->get('k'));
    }

    #[Test]
    public function putReplacesAndDeleteRemoves(): void
    {
        $clock = new SteppingClock(1_000);
        $store = new InMemoryCounterStore($clock);
        $store->increment('k', 3, 60);
        $store->put('k', 42, 5);

        self::assertSame(42, $store->get('k'));
        $clock->advance(5);
        self::assertSame(0, $store->get('k'));

        $store->put('k', 7, 60);
        $store->delete('k');
        self::assertSame(0, $store->get('k'));
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $store = new InMemoryCounterStore();
        $store->put('k', 9, 60);

        self::assertSame(9, $store->get('k'));
    }

    /** ADR-016: a counter per submitted principal must not pile up in a long-running process. */
    #[Test]
    public function expiredCountersAreDroppedEveryHundredWrites(): void
    {
        $clock = new SteppingClock(1_000);
        $store = new InMemoryCounterStore($clock);
        $store->put('live', 7, 60);
        for ($write = 0; $write < 98; ++$write) {
            $store->increment("k{$write}", 1, 10);
        }

        $clock->advance(10);
        self::assertSame(99, $store->size(), 'nothing is dropped before the hundredth write');

        $store->increment('last', 1, 10);
        self::assertSame([2, 7, 1], [$store->size(), $store->get('live'), $store->get('last')]);

        $store->increment('next', 1, 1);
        $clock->advance(1);
        $store->increment('after', 1, 10);
        self::assertSame(4, $store->size(), 'the count to the next cleanup starts over');
    }

    // ── RedisCounterStore ────────────────────────────────────────────────

    #[RequiresPhpExtension('redis')]
    #[Test]
    public function incrementSendsIncrbyAndExpireInOneTransaction(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('multi')->willReturnSelf();
        $redis->expects(self::once())->method('incrBy')->with('app:k', 3)->willReturnSelf();
        $redis->expects(self::once())->method('expire')->with('app:k', 60)->willReturnSelf();
        $redis->expects(self::once())->method('exec')->willReturn([7, true]);

        self::assertSame(7, (new RedisCounterStore($redis, 'app:'))->increment('k', 3, 60));
    }

    #[RequiresPhpExtension('redis')]
    #[Test]
    public function failedTransactionCountsAsZero(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->method('multi')->willReturnSelf();
        $redis->method('incrBy')->willReturnSelf();
        $redis->method('expire')->willReturnSelf();
        $redis->method('exec')->willReturn(false);

        self::assertSame(0, (new RedisCounterStore($redis))->increment('k', 1, 60));
    }

    /**
     * @return iterable<string, array{mixed, int}>
     */
    public static function replies(): iterable
    {
        yield 'integer' => [3, 3];
        yield 'numeric string' => ['42', 42];
        yield 'negative string' => ['-2', -2];
        yield 'missing key' => [false, 0];
        yield 'not a number' => ['abc', 0];
        yield 'number with trailing text' => ['12x', 0];
    }

    #[DataProvider('replies')]
    #[RequiresPhpExtension('redis')]
    #[Test]
    public function getReadsIntegersOnly(mixed $reply, int $expected): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('get')->with('auth:k')->willReturn($reply);

        self::assertSame($expected, (new RedisCounterStore($redis))->get('k'));
    }

    #[RequiresPhpExtension('redis')]
    #[Test]
    public function putSetsWithAnExpiryAndDeleteDeletes(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('set')->with('auth:k', '9', ['ex' => 30])->willReturn(true);
        $redis->expects(self::once())->method('del')->with('auth:k')->willReturn(1);

        $store = new RedisCounterStore($redis);
        $store->put('k', 9, 30);
        $store->delete('k');
    }
}
