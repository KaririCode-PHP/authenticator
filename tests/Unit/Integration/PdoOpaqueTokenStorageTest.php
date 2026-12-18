<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PdoOpaqueTokenStorageTest extends TestCase
{
    #[Test]
    public function consumeThatLosesTheDeleteGetsNothing(): void
    {
        $select = $this->createMock(\PDOStatement::class);
        $select->expects(self::once())->method('execute')->with(['h1', 1_800_000_000])->willReturn(true);
        $select->method('fetchColumn')->willReturn('{"sub":"u-1","scheme":"Bearer","roles":[],"scopes":[],"claims":{}}');
        $delete = $this->createMock(\PDOStatement::class);
        $delete->expects(self::once())->method('execute')->with(['h1', 1_800_000_000])->willReturn(true);
        $delete->method('rowCount')->willReturn(0);
        $pdo = $this->createMock(\PDO::class);
        $pdo->expects(self::exactly(2))->method('prepare')->willReturnCallback(static fn(string $sql): \PDOStatement => match ($sql) {
            'SELECT identity_json FROM auth_tokens WHERE token_hash = ? AND expires_at > ?' => $select,
            'DELETE FROM auth_tokens WHERE token_hash = ? AND expires_at > ?' => $delete,
        });

        self::assertNull((new PdoOpaqueTokenStorage($pdo, clock: new FrozenClock(1_800_000_000)))->consume('h1'));
    }

    #[Test]
    public function statementsCreateTheTableAndItsSubjectIndex(): void
    {
        self::assertSame(
            [
                'CREATE TABLE auth_tokens (token_hash CHAR(64) NOT NULL PRIMARY KEY, subject VARCHAR(255) NOT NULL, identity_json TEXT NOT NULL, expires_at BIGINT NOT NULL)',
                'CREATE INDEX auth_tokens_subject ON auth_tokens (subject)',
            ],
            PdoOpaqueTokenStorage::createTableStatements(),
        );
        self::assertCount(2, PdoOpaqueTokenStorage::createTableStatements('_' . str_repeat('t', 54)));
    }

    #[DataProvider('unsafeTables')]
    #[Test]
    public function onlyPlainTableNamesAreAccepted(string $table): void
    {
        $this->expectException(InvalidValueException::class);
        $this->expectExceptionCode(InvalidValueException::CODE);
        $this->expectExceptionMessage('PdoOpaqueTokenStorage: the table must be a plain name of at most 55 characters');

        PdoOpaqueTokenStorage::createTableStatements($table);
    }

    #[DataProvider('unsafeTables')]
    #[Test]
    public function constructorRefusesUnsafeTableNames(string $table): void
    {
        $this->expectException(ConfigurationException::class);

        new PdoOpaqueTokenStorage($this->createStub(\PDO::class), $table);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unsafeTables(): iterable
    {
        yield 'empty' => [''];
        yield 'injection' => ['tokens; DROP TABLE users'];
        yield 'leading digit' => ['1tokens'];
        yield 'schema-qualified' => ['auth.tokens'];
        yield 'trailing newline' => ["tokens\n"];
        yield 'too long' => [str_repeat('t', 56)];
    }
}
