<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class InMemoryOpaqueTokenStorageTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private InMemoryOpaqueTokenStorage $storage;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->storage = new InMemoryOpaqueTokenStorage($this->clock);
    }

    #[Test]
    public function tokenLivesUntilItsExpiry(): void
    {
        $this->storage->store('h1', self::identity('u-1'), self::at(60));

        $this->clock->advance(59);
        self::assertSame('u-1', $this->storage->find('h1')?->subject);

        $this->clock->advance(1);
        self::assertNull($this->storage->find('h1'));

        $this->clock->advance(-1);
        self::assertNull($this->storage->find('h1'), 'an expired entry is dropped, not hidden');
    }

    #[Test]
    public function consumeHandsTheIdentityOutOnce(): void
    {
        $this->storage->store('h1', self::identity('u-1'), self::at(60));

        self::assertSame('u-1', $this->storage->consume('h1')?->subject);
        self::assertNull($this->storage->consume('h1'));
        self::assertNull($this->storage->find('h1'));
    }

    #[Test]
    public function consumeOfAnExpiredTokenGivesNothing(): void
    {
        $this->storage->store('h1', self::identity('u-1'), self::at(60));
        $this->clock->advance(60);

        self::assertNull($this->storage->consume('h1'));
    }

    #[Test]
    public function extendMovesALiveExpiryAndNeverRevives(): void
    {
        $this->storage->store('live', self::identity('u-1'), self::at(60));
        $this->storage->store('expired', self::identity('u-1'), self::at(10));
        $this->clock->advance(10);

        $this->storage->extend('live', self::at(100));
        $this->storage->extend('expired', self::at(100));
        $this->storage->extend('unknown', self::at(100));
        $this->clock->advance(80);

        self::assertSame('u-1', $this->storage->find('live')?->subject);
        self::assertNull($this->storage->find('expired'));
        self::assertNull($this->storage->find('unknown'));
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

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $storage = new InMemoryOpaqueTokenStorage();
        $storage->store('live', self::identity('u-1'), new \DateTimeImmutable('+1 hour'));
        $storage->store('past', self::identity('u-1'), new \DateTimeImmutable('-1 second'));

        self::assertNotNull($storage->find('live'));
        self::assertNull($storage->find('past'));
    }

    #[Test]
    public function expiredEntriesAreDroppedEveryHundredStores(): void
    {
        $this->storage->store('live', self::identity('u-1'), self::at(60));
        for ($store = 0; $store < 98; ++$store) {
            $this->storage->store("h{$store}", self::identity('u-1'), self::at(10));
        }

        $this->clock->advance(10);
        self::assertSame(99, $this->storage->size(), 'nothing is dropped before the hundredth store');

        $this->storage->store('last', self::identity('u-1'), self::at(60));
        self::assertSame(2, $this->storage->size());
        self::assertNotNull($this->storage->find('live'));

        $this->storage->store('next', self::identity('u-1'), self::at(11));
        $this->clock->advance(1);
        $this->storage->store('after', self::identity('u-1'), self::at(60));
        self::assertSame(4, $this->storage->size(), 'the count to the next cleanup starts over');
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
