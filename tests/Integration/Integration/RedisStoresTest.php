<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Integration\Integration;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\RedisCounterStore;
use KaririCode\Authenticator\Integration\RedisOpaqueTokenStorage;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The Redis stores against a server: AUTHENTICATOR_TEST_REDIS names it as
 * "host:port". Without it the tests are skipped; CI sets it in the job
 * "Stores". Keys carry a random prefix and are removed afterwards.
 */
#[RequiresPhpExtension('redis')]
final class RedisStoresTest extends TestCase
{
    private \Redis $redis;

    private string $prefix;

    protected function setUp(): void
    {
        $server = getenv('AUTHENTICATOR_TEST_REDIS');
        if ($server === false || $server === '') {
            self::markTestSkipped('AUTHENTICATOR_TEST_REDIS names no server');
        }

        [$host, $port] = explode(':', $server) + [1 => '6379'];
        $this->redis = new \Redis();
        $this->redis->connect($host, (int) $port);
        $this->prefix = 'test:' . bin2hex(random_bytes(8)) . ':';
    }

    protected function tearDown(): void
    {
        if (isset($this->redis)) {
            $keys = $this->keys();
            $keys === [] ?: $this->redis->del($keys);
        }
    }

    #[Test]
    public function countersAddUpExpireAndReset(): void
    {
        $counters = new RedisCounterStore($this->redis, $this->prefix);

        self::assertSame(0, $counters->get('k'));
        self::assertSame([1, 4], [$counters->increment('k', 1, 60), $counters->increment('k', 3, 30)]);
        self::assertSame(4, $counters->get('k'));
        self::assertEqualsWithDelta(30, $this->redis->ttl($this->prefix . 'k'), 1);

        $counters->put('k', 1_800_000_000, 90);
        self::assertSame(1_800_000_000, $counters->get('k'));
        self::assertEqualsWithDelta(90, $this->redis->ttl($this->prefix . 'k'), 1);

        $counters->delete('k');
        self::assertSame(0, $counters->get('k'));
    }

    #[Test]
    public function aTokenIsStoredFoundExtendedAndConsumedOnce(): void
    {
        $storage = $this->storage();
        $identity = new Identity('u-1', AuthenticationScheme::Password, ['admin'], ['read'], ['name' => 'Ana Ç 🌵', 'session_start' => 1]);
        $storage->store('h1', $identity, new \DateTimeImmutable('+60 seconds'));

        self::assertEquals($identity, $storage->find('h1'));
        $storage->extend('h1', new \DateTimeImmutable('+600 seconds'));
        self::assertEqualsWithDelta(600, $this->redis->ttl($this->prefix . 'h1'), 1);

        self::assertEquals($identity, $storage->consume('h1'));
        self::assertNull($storage->consume('h1'));

        $storage->extend('h1', new \DateTimeImmutable('+600 seconds'));
        self::assertNull($storage->find('h1'), 'extend() never revives a token');
    }

    #[Test]
    public function deleteAllReachesEveryTokenOfTheSubjectOnly(): void
    {
        $storage = $this->storage();
        self::store($storage, 'a1', 'u-1');
        self::store($storage, 'a2', 'u-1');
        self::store($storage, 'b1', 'u-2');

        $storage->deleteAll('u-1');

        self::assertSame([null, null, 'u-2'], [$storage->find('a1'), $storage->find('a2'), $storage->find('b1')?->subject]);
        self::assertCount(2, $this->keys(), 'the token of u-2 and its index');
    }

    /** ADR-016: the token below used to lose its index entry, and no later call could reach it. */
    #[Test]
    public function aTokenStoredWhileDeleteAllRunsStaysInReachOfTheNextOne(): void
    {
        $other = $this->storage();
        $racing = new class extends \Redis {
            public ?\Closure $afterRead = null;

            #[\Override]
            public function zRange(string $key, string|int $start, string|int $end, array|bool|null $options = null): \Redis|array|false
            {
                $members = parent::zRange($key, $start, $end, $options);
                [$afterRead, $this->afterRead] = [$this->afterRead, null];
                $afterRead === null ?: $afterRead();

                return $members;
            }
        };
        $racing->connect($this->redis->getHost(), $this->redis->getPort());
        $racing->afterRead = static fn() => self::store($other, 'new', 'u-1');
        self::store($other, 'old', 'u-1');

        (new RedisOpaqueTokenStorage($racing, $this->prefix))->deleteAll('u-1');
        self::assertNull($other->find('old'));
        self::assertNotNull($other->find('new'), 'signed in after the read');

        $other->deleteAll('u-1');
        self::assertNull($other->find('new'));
        self::assertSame([], $this->keys());
    }

    private function storage(): RedisOpaqueTokenStorage
    {
        return new RedisOpaqueTokenStorage($this->redis, $this->prefix);
    }

    private static function store(OpaqueTokenStorage $storage, string $hash, string $subject): void
    {
        $storage->store($hash, new Identity($subject, AuthenticationScheme::Password), new \DateTimeImmutable('+60 seconds'));
    }

    /** @return list<string> */
    private function keys(): array
    {
        $keys = $this->redis->keys($this->prefix . '*');

        return is_array($keys) ? array_values($keys) : [];
    }
}
