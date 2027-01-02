<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Integration\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[RequiresPhpExtension('pdo_sqlite')]
final class PdoOpaqueTokenStorageTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private \PDO $pdo;

    private SteppingClock $clock;

    private PdoOpaqueTokenStorage $storage;

    protected function setUp(): void
    {
        $this->pdo = new \PDO('sqlite::memory:');
        foreach (PdoOpaqueTokenStorage::createTableStatements('auth_sessions') as $statement) {
            $this->pdo->exec($statement);
        }

        $this->clock = new SteppingClock(self::NOW);
        $this->storage = new PdoOpaqueTokenStorage($this->pdo, 'auth_sessions', $this->clock);
    }

    #[Test]
    public function identityRoundTripsThroughTheTable(): void
    {
        $identity = new Identity('u-1', AuthenticationScheme::Password, ['admin'], ['read'], ['tid' => 't-1', 'session_start' => self::NOW]);
        $this->storage->store(str_repeat('a', 64), $identity, self::at(60));

        self::assertEquals($identity, $this->storage->find(str_repeat('a', 64)));
        self::assertSame(
            [['token_hash' => str_repeat('a', 64), 'subject' => 'u-1', 'expires_at' => self::NOW + 60]],
            $this->pdo->query('SELECT token_hash, subject, expires_at FROM auth_sessions')?->fetchAll(\PDO::FETCH_ASSOC),
        );
    }

    #[Test]
    public function tokenLivesUntilItsExpiry(): void
    {
        $this->storage->store('h1', self::identity('u-1'), self::at(60));

        $this->clock->advance(59);
        self::assertSame('u-1', $this->storage->find('h1')?->subject);

        $this->clock->advance(1);
        self::assertNull($this->storage->find('h1'));
        self::assertNull($this->storage->consume('h1'));
    }

    #[Test]
    public function consumeHandsTheIdentityOutOnce(): void
    {
        $this->storage->store('h1', self::identity('u-1'), self::at(60));
        $other = new PdoOpaqueTokenStorage($this->pdo, 'auth_sessions', $this->clock);

        self::assertSame('u-1', $this->storage->consume('h1')?->subject);
        self::assertNull($other->consume('h1'));
        self::assertNull($this->storage->find('h1'));
    }

    #[Test]
    public function extendMovesALiveExpiryAndNeverRevives(): void
    {
        $this->storage->store('live', self::identity('u-1'), self::at(60));
        $this->storage->store('expired', self::identity('u-1'), self::at(10));
        $this->clock->advance(10);

        $this->storage->extend('live', self::at(100));
        $this->storage->extend('expired', self::at(100));
        $this->clock->advance(80);

        self::assertSame('u-1', $this->storage->find('live')?->subject);
        self::assertNull($this->storage->find('expired'));
    }

    #[Test]
    public function deleteAllRemovesOneSubjectOnly(): void
    {
        $this->storage->store('a1', self::identity('u-1'), self::at(60));
        $this->storage->store('a2', self::identity('u-1'), self::at(60));
        $this->storage->store('b1', self::identity('u-2'), self::at(60));

        $this->storage->delete('a1');
        self::assertNull($this->storage->find('a1'));
        self::assertNotNull($this->storage->find('a2'));

        $this->storage->deleteAll('u-1');
        self::assertNull($this->storage->find('a2'));
        self::assertSame('u-2', $this->storage->find('b1')?->subject);
    }

    /** The trigger stores a token while the DELETE of deleteAll() runs, as the commit of another process can. */
    #[Test]
    #[Group('fail-closed')]
    public function deleteAllAlsoRemovesATokenThatIsStoredWhileItRuns(): void
    {
        $this->storage->store('old', self::identity('u-1'), self::at(60));
        $this->storage->store('theirs', self::identity('u-2'), self::at(60));
        $this->pdo->exec("CREATE TRIGGER rotation AFTER DELETE ON auth_sessions WHEN OLD.token_hash = 'old'
            BEGIN INSERT INTO auth_sessions VALUES ('new', OLD.subject, OLD.identity_json, OLD.expires_at); END");

        $this->storage->deleteAll('u-1');

        self::assertNull($this->storage->find('new'));
        self::assertNotNull($this->storage->find('theirs'));
    }

    /** In a transaction a database may go on showing what another process deleted meanwhile. */
    #[Test]
    public function deleteAllEndsWhenTheDatabaseKeepsShowingARow(): void
    {
        $this->storage->store('kept', self::identity('u-1'), self::at(60));
        $this->pdo->exec('CREATE TABLE deletes (subject TEXT)');
        $this->pdo->exec('CREATE TRIGGER kept BEFORE DELETE ON auth_sessions BEGIN INSERT INTO deletes VALUES (OLD.subject); SELECT RAISE(IGNORE); END');

        $this->storage->deleteAll('u-1');

        self::assertSame(['u-1'], array_values(array_unique($this->pdo->query('SELECT subject FROM deletes')?->fetchAll(\PDO::FETCH_COLUMN) ?: [])));
    }

    #[Test]
    public function purgeRemovesExpiredRowsOnly(): void
    {
        $this->storage->store('old', self::identity('u-1'), self::at(10));
        $this->storage->store('due', self::identity('u-1'), self::at(20));
        $this->storage->store('live', self::identity('u-1'), self::at(21));
        $this->clock->advance(20);

        self::assertSame(2, $this->storage->purgeExpired());
        self::assertSame(['live'], $this->pdo->query('SELECT token_hash FROM auth_sessions')?->fetchAll(\PDO::FETCH_COLUMN));
    }

    #[Test]
    public function unreadableRowReadsAsAbsent(): void
    {
        $this->pdo->exec("INSERT INTO auth_sessions VALUES ('h1', 'u-1', '{\"sub\":1}', " . (self::NOW + 60) . ')');

        self::assertNull($this->storage->find('h1'));
    }

    #[Test]
    public function defaultTableAndSystemClock(): void
    {
        foreach (PdoOpaqueTokenStorage::createTableStatements() as $statement) {
            $this->pdo->exec($statement);
        }

        $storage = new PdoOpaqueTokenStorage($this->pdo);
        $storage->store('live', self::identity('u-1'), new \DateTimeImmutable('+1 hour'));
        $storage->store('past', self::identity('u-1'), new \DateTimeImmutable('-1 second'));

        self::assertNotNull($storage->find('live'));
        self::assertNull($storage->find('past'));
        self::assertSame(1, $storage->purgeExpired());
        self::assertSame(
            ['auth_tokens', 'auth_tokens_subject'],
            $this->pdo->query("SELECT name FROM sqlite_master WHERE tbl_name = 'auth_tokens' AND sql IS NOT NULL ORDER BY name")?->fetchAll(\PDO::FETCH_COLUMN),
        );
    }

    private static function identity(string $subject): Identity
    {
        return new Identity($subject, AuthenticationScheme::Password);
    }

    private static function at(int $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (self::NOW + $seconds));
    }
}
