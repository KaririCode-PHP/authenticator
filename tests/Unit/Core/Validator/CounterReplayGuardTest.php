<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Core\Validator\CounterReplayGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class CounterReplayGuardTest extends TestCase
{
    /** @return iterable<string, array{int, bool}> what the store answers, and whether the token is accepted */
    public static function answers(): iterable
    {
        yield 'the first use' => [1, true];
        yield 'a replay' => [2, false];
        yield 'a store that did not count' => [0, false];
    }

    #[DataProvider('answers')]
    #[Test]
    public function onlyTheFirstIncrementAcceptsTheIdentifier(int $answer, bool $accepted): void
    {
        $store = $this->createMock(CounterStore::class);
        $store->expects(self::once())->method('increment')->with('auth.replay.' . hash('sha256', 'jti-1'), 1, 300)->willReturn($answer);

        self::assertSame($accepted, (new CounterReplayGuard($store))->consume('jti-1', 300));
    }

    #[Test]
    public function aLifetimeIsAtLeastOneSecond(): void
    {
        $store = $this->createMock(CounterStore::class);
        $store->expects(self::once())->method('increment')->with(self::anything(), 1, 1)->willReturn(1);

        self::assertTrue((new CounterReplayGuard($store))->consume('jti-1', 0));
    }
}
