<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Integration\PdoCounterStore;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PdoCounterStoreTest extends TestCase
{
    #[Test]
    #[RequiresPhpExtension('pdo_sqlite')]
    public function theTableHoldsAHashOfTheKeyByTheSystemClock(): void
    {
        $pdo = new \PDO('sqlite::memory:');
        array_map($pdo->exec(...), PdoCounterStore::createTableStatements());
        $before = time();
        (new PdoCounterStore($pdo))->increment('ana@example.com', 2, 60);
        $row = $pdo->query('SELECT counter_key, counter_value, expires_at FROM auth_counters')?->fetch(\PDO::FETCH_NUM);

        self::assertIsArray($row);
        self::assertSame([hash('sha256', 'ana@example.com'), 2], [$row[0], $row[1]]);
        self::assertGreaterThanOrEqual($before + 60, $row[2]);
        self::assertLessThanOrEqual(time() + 60, $row[2]);
    }

    /** @return iterable<string, array{string}> */
    public static function unsafeTables(): iterable
    {
        yield 'empty' => [''];
        yield 'injection' => ['counters; DROP TABLE users'];
        yield 'schema-qualified' => ['auth.counters'];
        yield 'trailing newline' => ["counters\n"];
        yield 'too long' => [str_repeat('t', 56)];
    }

    #[DataProvider('unsafeTables')]
    #[Test]
    public function onlyPlainTableNamesAreAccepted(string $table): void
    {
        foreach ([static fn(): array => PdoCounterStore::createTableStatements($table), fn(): PdoCounterStore => new PdoCounterStore($this->createStub(\PDO::class), $table)] as $call) {
            try {
                $call();
                self::fail('the name goes into the SQL');
            } catch (InvalidValueException $refused) {
                self::assertSame('PdoCounterStore: the table must be a plain name of at most 55 characters', $refused->getMessage());
            }
        }
    }
}
