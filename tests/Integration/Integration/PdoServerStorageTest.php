<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Integration\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * PdoOpaqueTokenStorage against the database servers it names. Each variable
 * holds "dsn|user|password"; without it the case is skipped. CI sets them in
 * the job "Stores". The table has a random name and is dropped afterwards.
 */
final class PdoServerStorageTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[DataProvider('servers')]
    #[Test]
    public function theContractHoldsOnTheServer(string $variable): void
    {
        $server = getenv($variable);
        if ($server === false || $server === '') {
            self::markTestSkipped("{$variable} names no server");
        }

        [$dsn, $user, $password] = explode('|', $server) + [1 => '', 2 => ''];
        $pdo = new \PDO($dsn, $user, $password);
        $table = 'auth_' . bin2hex(random_bytes(6));

        try {
            foreach (PdoOpaqueTokenStorage::createTableStatements($table) as $statement) {
                $pdo->exec($statement);
            }

            self::exercise($pdo, $table);
        } finally {
            $pdo->exec("DROP TABLE IF EXISTS {$table}");
        }
    }

    /** @return iterable<string, array{string}> */
    public static function servers(): iterable
    {
        yield 'PostgreSQL' => ['AUTHENTICATOR_TEST_PGSQL'];
        yield 'MySQL' => ['AUTHENTICATOR_TEST_MYSQL'];
        yield 'MariaDB' => ['AUTHENTICATOR_TEST_MARIADB'];
    }

    private static function exercise(\PDO $pdo, string $table): void
    {
        $clock = new SteppingClock(self::NOW);
        $storage = new PdoOpaqueTokenStorage($pdo, $table, $clock);
        [$live, $short, $other] = [hash('sha256', 'live'), hash('sha256', 'short'), hash('sha256', 'other')];
        $identity = new Identity('u-1', AuthenticationScheme::Password, ['admin'], ['read'], ['name' => 'Ana Ç 🌵', 'session_start' => self::NOW]);

        $storage->store($live, $identity, self::at(60));
        $storage->store($short, $identity, self::at(10));
        $storage->store($other, new Identity('u-2', AuthenticationScheme::Password), self::at(200));
        self::assertEquals($identity, $storage->find($live));

        $clock->advance(10);
        $storage->extend($live, self::at(100));
        $storage->extend($short, self::at(100));
        self::assertNull($storage->find($short), 'extend() never revives a token');
        self::assertSame(1, $storage->purgeExpired());

        $clock->advance(60);
        self::assertEquals($identity, $storage->consume($live));
        self::assertNull($storage->consume($live));

        $storage->store($live, $identity, self::at(200));
        $storage->deleteAll('u-1');
        self::assertSame([null, 'u-2'], [$storage->find($live), $storage->find($other)?->subject]);
    }

    private static function at(int $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (self::NOW + $seconds));
    }
}
