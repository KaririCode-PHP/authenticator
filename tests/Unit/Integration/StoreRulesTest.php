<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Validator\CounterReplayGuard;
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Integration\StoreRules;
use KaririCode\Authenticator\Tests\Fixture\FaultyCounterStore;
use KaririCode\Authenticator\Tests\Fixture\FaultyReplayGuard;
use KaririCode\Authenticator\Tests\Fixture\FaultyTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\FileCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * The rules find the fault of each store that has one, and nothing in the
 * stores of the package. A store that loses calls of other processes is found
 * with processes.
 */
final class StoreRulesTest extends TestCase
{
    private SteppingClock $clock;

    private StoreRules $rules;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(1_800_000_000);
        $this->rules = new StoreRules($this->clock, $this->clock->advance(...), processes: 1);
    }

    #[Test]
    public function theStoresOfOneProcessKeepEveryOtherRule(): void
    {
        self::assertNull($this->rules->brokenByCounters(fn(): CounterStore => new InMemoryCounterStore($this->clock)));
        self::assertNull($this->rules->brokenByReplayGuard(fn(): ReplayGuard => new InMemoryReplayGuard($this->clock)));
        self::assertNull($this->rules->brokenByReplayGuard(fn(): ReplayGuard => new CounterReplayGuard(new InMemoryCounterStore($this->clock))));
        self::assertNull($this->rules->brokenByTokens(fn(): OpaqueTokenStorage => new InMemoryOpaqueTokenStorage($this->clock)));
    }

    /** @return iterable<string, array{string, string}> */
    public static function faultsOfCounters(): iterable
    {
        yield from self::named([
            ['reads -1 for nothing', 'a key that is missing reads 0'],
            ['answers the old value', 'increment() adds and answers the new value'],
            ['stops at zero', 'increment() by a negative number goes below zero'],
            ['adds where it puts', 'put() replaces the value'],
            ['deletes nothing', 'delete() removes the key'],
            ['ignores the case', 'every byte of a key counts'],
            ['trims', 'every byte of a key counts'],
            ['ignores accents', 'every byte of a key counts'],
            ['cuts', 'every byte of a key counts'],
            ['reads a long lifetime as a date', 'a lifetime can be longer than 30 days'],
            ['expires early', 'a key lives until its lifetime ends'],
            ['never expires', 'a key is gone when its lifetime ends'],
            ['keeps the first expiry', 'increment() and put() begin the lifetime again'],
        ]);
    }

    #[Test]
    #[DataProvider('faultsOfCounters')]
    public function theBrokenRuleOfACounterStoreIsNamed(string $fault, string $rule): void
    {
        self::assertSame($rule, $this->rules->brokenByCounters(fn(): CounterStore => $this->counters($fault)));
    }

    /** @return iterable<string, array{string, string}> */
    public static function faultsOfGuards(): iterable
    {
        yield from self::named([
            ['accepts everything', 'an identifier is accepted once'],
            ['ignores the case', 'every byte of an identifier counts'],
            ['reads a long lifetime as a date', 'a lifetime can be longer than 30 days'],
            ['expires early', 'an identifier is remembered until its lifetime ends'],
            ['never expires', 'an identifier is forgotten when its lifetime ends'],
        ]);
    }

    #[Test]
    #[DataProvider('faultsOfGuards')]
    public function theBrokenRuleOfAReplayGuardIsNamed(string $fault, string $rule): void
    {
        self::assertSame($rule, $this->rules->brokenByReplayGuard(fn(): ReplayGuard => new FaultyReplayGuard($this->counters($fault), $fault)));
    }

    /** @return iterable<string, array{string, string}> */
    public static function faultsOfStorages(): iterable
    {
        yield from self::named([
            ['answers for nothing', 'a token that is missing gives no identity'],
            ['forgets the claims', 'find() gives the identity as it was stored'],
            ['consumes again', 'consume() gives the identity once'],
            ['refuses a long lifetime', 'a lifetime can be longer than 30 days'],
            ['deletes nothing', 'delete() removes one token'],
            ['deletes everyone', 'deleteAll() removes every token of its subject, and no other'],
            ['expires early', 'a token lives until it expires'],
            ['never expires', 'a token is gone when it expires'],
            ['extends nothing', 'extend() moves the expiry of a live token'],
            ['revives', 'extend() brings no token back'],
        ]);
    }

    #[Test]
    #[DataProvider('faultsOfStorages')]
    public function theBrokenRuleOfATokenStorageIsNamed(string $fault, string $rule): void
    {
        self::assertSame($rule, $this->rules->brokenByTokens(fn(): OpaqueTokenStorage => new FaultyTokenStorage(new InMemoryOpaqueTokenStorage($this->clock), $this->clock, $fault)));
    }

    #[Test]
    #[RequiresPhpExtension('pcntl')]
    #[RequiresPhpExtension('posix')]
    #[TestWith([true, null])]
    #[TestWith([false, 'two processes that increment a key at once both count'])]
    public function aStoreThatReadsAndThenWritesIsFoundWithProcesses(bool $locks, ?string $rule): void
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'counter');
        $rules = new StoreRules($this->clock, $this->clock->advance(...));

        try {
            self::assertSame($rule, $rules->brokenByCounters(fn(): CounterStore => new FileCounterStore(new InMemoryCounterStore($this->clock), $file, $locks)));
        } finally {
            unlink($file);
        }
    }

    /** Each process of these stores has a memory of its own. */
    #[Test]
    #[RequiresPhpExtension('pcntl')]
    #[RequiresPhpExtension('posix')]
    public function aStoreThatProcessesDoNotShareIsFoundWithProcesses(): void
    {
        $rules = new StoreRules($this->clock, $this->clock->advance(...), processes: 2);
        $storage = new InMemoryOpaqueTokenStorage($this->clock);

        self::assertSame('of the processes that present an identifier at once one is accepted', $rules->brokenByReplayGuard(fn(): ReplayGuard => new InMemoryReplayGuard($this->clock)));
        self::assertSame('of the processes that consume a token at once one gets its identity', $rules->brokenByTokens(static fn(): OpaqueTokenStorage => $storage));
    }

    private function counters(string $fault): FaultyCounterStore
    {
        return new FaultyCounterStore(new InMemoryCounterStore($this->clock), $this->clock, $fault);
    }

    /**
     * @param list<array{string, string}> $faults
     *
     * @return iterable<string, array{string, string}>
     */
    private static function named(array $faults): iterable
    {
        foreach ($faults as $fault) {
            yield $fault[0] => $fault;
        }
    }
}
