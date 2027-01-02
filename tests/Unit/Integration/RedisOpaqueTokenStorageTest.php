<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\IdentityCodec;
use KaririCode\Authenticator\Integration\RedisOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[RequiresPhpExtension('redis')]
final class RedisOpaqueTokenStorageTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[DataProvider('lifetimes')]
    #[Test]
    public function storeWritesTheTokenAndIndexesItInOneTransaction(int $seconds, int $ttl): void
    {
        $index = 'app:subject:' . hash('sha256', 'u-1');
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('multi')->willReturnSelf();
        $redis->expects(self::once())->method('set')->with('app:h1', IdentityCodec::encode(self::identity()), ['ex' => $ttl])->willReturnSelf();
        $redis->expects(self::once())->method('zAdd')->with($index, self::NOW + $ttl, 'h1')->willReturnSelf();
        $redis->expects(self::once())->method('zRemRangeByScore')->with($index, '-inf', (string) self::NOW)->willReturnSelf();
        $redis->expects(self::once())->method('expire')->with($index, TokenPolicy::MAX_LIFETIME_SECONDS)->willReturnSelf();
        $redis->expects(self::once())->method('exec')->willReturn([true, 1, 0, true]);

        self::storage($redis)->store('h1', self::identity(), new \DateTimeImmutable('@' . (self::NOW + $seconds)));
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function lifetimes(): iterable
    {
        yield 'a session' => [1800, 1800];
        yield 'past its expiry' => [-5, 1];
        yield 'longer than any token' => [TokenPolicy::MAX_LIFETIME_SECONDS + 1, TokenPolicy::MAX_LIFETIME_SECONDS];
    }

    #[Test]
    public function findDecodesTheStoredIdentity(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->method('get')->willReturnMap([['app:h1', IdentityCodec::encode(self::identity())], ['app:h2', false]]);

        self::assertEquals(self::identity(), self::storage($redis)->find('h1'));
        self::assertNull(self::storage($redis)->find('h2'));
    }

    #[DataProvider('consumeReplies')]
    #[Test]
    public function consumeReturnsTheIdentityOnlyWhenItsDeleteWon(mixed $replies, bool $won): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('multi')->willReturnSelf();
        $redis->expects(self::once())->method('get')->with('app:h1')->willReturnSelf();
        $redis->expects(self::once())->method('del')->with('app:h1')->willReturnSelf();
        $redis->expects(self::once())->method('exec')->willReturn($replies);

        self::assertSame($won ? 'u-1' : null, self::storage($redis)->consume('h1')?->subject);
    }

    /**
     * @return iterable<string, array{mixed, bool}>
     */
    public static function consumeReplies(): iterable
    {
        $json = IdentityCodec::encode(self::identity());

        yield 'deleted by this call' => [[$json, 1], true];
        yield 'deleted by another caller' => [[$json, 0], false];
        yield 'unknown token' => [[false, 0], false];
        yield 'failed transaction' => [false, false];
        yield 'short reply' => [[$json], false];
    }

    #[Test]
    public function extendMovesTheTtlAndTheIndexScore(): void
    {
        $index = 'app:subject:' . hash('sha256', 'u-1');
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('get')->with('app:h1')->willReturn(IdentityCodec::encode(self::identity()));
        $redis->expects(self::once())->method('multi')->willReturnSelf();
        $redis->expects(self::exactly(2))->method('expire')
            ->willReturnCallback(static function (string $key, int $ttl) use ($index, $redis): \Redis {
                self::assertContains([$key, $ttl], [['app:h1', 600], [$index, TokenPolicy::MAX_LIFETIME_SECONDS]]);

                return $redis;
            });
        $redis->expects(self::once())->method('zAdd')->with($index, self::NOW + 600, 'h1')->willReturnSelf();
        $redis->expects(self::once())->method('exec')->willReturn([true, 0, true]);

        self::storage($redis)->extend('h1', new \DateTimeImmutable('@' . (self::NOW + 600)));
    }

    #[Test]
    public function extendLeavesAnUnknownTokenAlone(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('get')->with('app:h1')->willReturn(false);
        $redis->expects(self::never())->method('multi');
        $redis->expects(self::never())->method('expire');

        self::storage($redis)->extend('h1', new \DateTimeImmutable('@' . (self::NOW + 600)));
    }

    #[Test]
    public function deleteRemovesTheKey(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::once())->method('del')->with('app:h1')->willReturn(1);

        self::storage($redis)->delete('h1');
    }

    /**
     * The index itself is never deleted: a token stored between the read and
     * the deletes would leave it and escape every later deleteAll() (ADR-016).
     *
     * @param list<string> $hashes
     */
    #[DataProvider('indexes')]
    #[Test]
    public function deleteAllRemovesTheTokensItReadAndTheirIndexEntries(mixed $members, array $hashes): void
    {
        $index = 'app:subject:' . hash('sha256', 'u-1');
        $calls = $hashes === [] ? 0 : 1;
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::exactly($calls + 1))->method('zRange')->with($index, 0, -1)->willReturnOnConsecutiveCalls($members, []);
        $redis->expects(self::exactly($calls))->method('del')->with(array_map(static fn(string $hash): string => 'app:' . $hash, $hashes))->willReturn(2);
        $redis->expects(self::exactly($calls))->method('zRem')->with($index, ...$hashes)->willReturn(2);

        self::storage($redis)->deleteAll('u-1');
    }

    /** The second read finds the token that took the place of the first while deleteAll() ran. */
    #[Test]
    #[Group('fail-closed')]
    public function deleteAllAlsoRemovesATokenThatIsStoredWhileItRuns(): void
    {
        $deleted = [];
        $redis = $this->createMock(\Redis::class);
        $redis->method('zRange')->willReturnOnConsecutiveCalls(['old'], ['new'], []);
        $redis->method('del')->willReturnCallback(static function (array $keys) use (&$deleted): int {
            $deleted = [...$deleted, ...$keys];

            return 1;
        });
        $redis->expects(self::exactly(2))->method('zRem')->willReturn(1);

        self::storage($redis)->deleteAll('u-1');

        self::assertSame(['app:old', 'app:new'], $deleted);
    }

    #[Test]
    public function deleteAllEndsWhenTheServerTakesNoWrites(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->expects(self::exactly(10))->method('zRange')->willReturn(['h1']);
        $redis->method('del')->willReturn(false);
        $redis->method('zRem')->willReturn(false);

        self::storage($redis)->deleteAll('u-1');
    }

    /**
     * @return iterable<string, array{mixed, list<string>}>
     */
    public static function indexes(): iterable
    {
        yield 'two tokens' => [['h1', 'h2'], ['h1', 'h2']];
        yield 'no index' => [[], []];
        yield 'failed read' => [false, []];
        yield 'odd member' => [[7, 'h1'], ['h1']];
    }

    #[Test]
    public function defaultsUseTheAuthPrefixAndTheSystemClock(): void
    {
        $redis = $this->createMock(\Redis::class);
        $redis->method('multi')->willReturnSelf();
        $redis->expects(self::once())->method('set')
            ->with('auth:token:h1', self::anything(), self::callback(static fn(array $options): bool => in_array($options['ex'] ?? 0, [59, 60], true)))
            ->willReturnSelf();
        $redis->method('zAdd')->willReturnSelf();
        $redis->method('zRemRangeByScore')->willReturnSelf();
        $redis->method('expire')->willReturnSelf();
        $redis->method('exec')->willReturn([]);

        (new RedisOpaqueTokenStorage($redis))->store('h1', self::identity(), new \DateTimeImmutable('+60 seconds'));
    }

    private static function storage(\Redis $redis): RedisOpaqueTokenStorage
    {
        return new RedisOpaqueTokenStorage($redis, 'app:', new FrozenClock(self::NOW));
    }

    private static function identity(): Identity
    {
        return new Identity('u-1', AuthenticationScheme::Password, ['admin'], [], ['tid' => 't-1']);
    }
}
