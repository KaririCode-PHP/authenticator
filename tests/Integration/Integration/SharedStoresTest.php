<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Integration\Integration;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Validator\CounterReplayGuard;
use KaririCode\Authenticator\Integration\PdoCounterStore;
use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
use KaririCode\Authenticator\Integration\RedisCounterStore;
use KaririCode\Authenticator\Integration\RedisOpaqueTokenStorage;
use KaririCode\Authenticator\Integration\StoreRules;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The stores that processes share keep every rule of their contracts, with
 * four processes at once: SQLite in a file, and the servers whose variables
 * hold "dsn|user|password", or "host:port" for Redis. Without the variable the
 * case is skipped. CI sets them in the job "Stores".
 */
#[RequiresPhpExtension('pcntl')]
#[RequiresPhpExtension('posix')]
final class SharedStoresTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private string $name;

    protected function setUp(): void
    {
        $this->name = 'auth_' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        @unlink($this->file());
    }

    /** @return iterable<string, array{string}> */
    public static function databases(): iterable
    {
        yield 'SQLite' => [''];
        yield 'PostgreSQL' => ['AUTHENTICATOR_TEST_PGSQL'];
        yield 'MySQL' => ['AUTHENTICATOR_TEST_MYSQL'];
        yield 'MariaDB' => ['AUTHENTICATOR_TEST_MARIADB'];
    }

    #[DataProvider('databases')]
    #[Test]
    public function theStoresInADatabaseKeepEveryRule(string $variable): void
    {
        $clock = new SteppingClock(self::NOW);
        $rules = new StoreRules($clock, $clock->advance(...));
        $pdo = $this->connect($variable);
        array_map($pdo->exec(...), [...PdoCounterStore::createTableStatements($this->name), ...PdoOpaqueTokenStorage::createTableStatements($this->name . '_tokens')]);
        $pdo = null; // a child that is killed must not share a connection of the parent

        try {
            $counters = fn(): CounterStore => new PdoCounterStore($this->connect($variable), $this->name, $clock);

            self::assertNull($rules->brokenByCounters($counters));
            self::assertNull($rules->brokenByReplayGuard(static fn(): ReplayGuard => new CounterReplayGuard($counters())));
            self::assertNull($rules->brokenByTokens(fn(): OpaqueTokenStorage => new PdoOpaqueTokenStorage($this->connect($variable), $this->name . '_tokens', $clock)));
        } finally {
            array_map($this->connect($variable)->exec(...), ["DROP TABLE {$this->name}", "DROP TABLE {$this->name}_tokens"]);
        }
    }

    #[DataProvider('databases')]
    #[Test]
    public function aCounterHoldsEveryIntegerAndIsPurgedWhenItEnded(string $variable): void
    {
        $clock = new SteppingClock(self::NOW);
        $pdo = $this->connect($variable);
        array_map($pdo->exec(...), PdoCounterStore::createTableStatements($this->name));

        try {
            $store = new PdoCounterStore($pdo, $this->name, $clock);

            self::assertSame([-3, -5, 0], [$store->increment('down', -3, 10), $store->increment('down', -2, 10), $store->increment('down', 5, 10)]);
            $store->put('great', PHP_INT_MAX - 1, PHP_INT_MAX);
            self::assertSame([PHP_INT_MAX - 1, PHP_INT_MAX], [$store->get('great'), $store->increment('great', 1, PHP_INT_MAX)]);

            $clock->advance(10);
            self::assertSame([0, 1], [$store->get('down'), $store->purgeExpired()]);
            self::assertSame([0, PHP_INT_MAX], [$store->purgeExpired(), $store->get('great')]);
        } finally {
            $pdo->exec("DROP TABLE {$this->name}");
        }
    }

    #[RequiresPhpExtension('redis')]
    #[Test]
    public function theStoresInRedisKeepEveryRule(): void
    {
        $server = (string) getenv('AUTHENTICATOR_TEST_REDIS');

        if ($server === '') {
            self::markTestSkipped('AUTHENTICATOR_TEST_REDIS names no server');
        }

        $connect = static function () use ($server): \Redis {
            [$host, $port] = explode(':', $server) + [1 => '6379'];
            $redis = new \Redis();
            $redis->connect($host, (int) $port);

            return $redis;
        };
        $rules = new StoreRules();

        self::assertNull($rules->brokenByCounters(fn(): CounterStore => new RedisCounterStore($connect(), $this->name . ':')));
        self::assertNull($rules->brokenByReplayGuard(fn(): ReplayGuard => new CounterReplayGuard(new RedisCounterStore($connect(), $this->name . ':'))));
        self::assertNull($rules->brokenByTokens(fn(): OpaqueTokenStorage => new RedisOpaqueTokenStorage($connect(), $this->name . ':')));
    }

    private function connect(string $variable): \PDO
    {
        $server = $variable === '' ? 'sqlite:' . $this->file() : (string) getenv($variable);

        if ($server === '') {
            self::markTestSkipped("{$variable} names no server");
        }

        [$dsn, $user, $password] = explode('|', $server) + [1 => '', 2 => ''];

        return new \PDO($dsn, $user, $password);
    }

    private function file(): string
    {
        return sys_get_temp_dir() . '/' . $this->name . '.sqlite';
    }
}
