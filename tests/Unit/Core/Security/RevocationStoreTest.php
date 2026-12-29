<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\RecordingCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class RevocationStoreTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[Test]
    public function revokedTokenStaysRevokedUntilNoValidatorAcceptsIt(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revoke('jti-1', new \DateTimeImmutable('@' . (self::NOW + 60)));

        self::assertTrue($store->isTokenRevoked('jti-1'));
        self::assertTrue($store->isRevoked('jti-1', 'u-42', self::NOW));
        self::assertFalse($store->isTokenRevoked('jti-2'));
        $clock->advance(60 + JwtValidationPolicy::MAX_CLOCK_SKEW - 1);
        self::assertTrue($store->isTokenRevoked('jti-1'));
        $clock->advance(1);
        self::assertFalse($store->isTokenRevoked('jti-1'));
    }

    #[Test]
    public function pastExpiryStillRevokesForASecond(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revoke('jti-1', new \DateTimeImmutable('@' . (self::NOW - 1000)));

        self::assertTrue($store->isTokenRevoked('jti-1'));
        $clock->advance(1);
        self::assertFalse($store->isTokenRevoked('jti-1'));
    }

    /** A token of another issuer may name any exp: the sums of its lifetime stay integers. */
    #[Test]
    public function aTokenWithAnExtremeExpiryIsRevokedToo(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revoke('jti-late', new \DateTimeImmutable('@' . PHP_INT_MAX));
        $store->revoke('jti-early', new \DateTimeImmutable('@' . PHP_INT_MIN));

        self::assertTrue($store->isTokenRevoked('jti-early'));
        $clock->advance(50 * 365 * 86400);
        self::assertTrue($store->isTokenRevoked('jti-late'));
        self::assertFalse($store->isTokenRevoked('jti-early'));
    }

    /** The record has an upper bound, so no store has to add a lifetime beyond the integers to its clock. */
    #[Test]
    public function aRevocationIsRememberedForAHundredYearsAtMost(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revoke('jti-1', new \DateTimeImmutable('@' . PHP_INT_MAX));

        $clock->advance(100 * 31_557_600 - 1);
        self::assertTrue($store->isTokenRevoked('jti-1'));
        $clock->advance(1);
        self::assertFalse($store->isTokenRevoked('jti-1'));
    }

    #[Test]
    public function claimHasOneWinner(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $expiry = new \DateTimeImmutable('@' . (self::NOW + 60));

        self::assertTrue($store->claim('jti-1', $expiry));
        self::assertFalse($store->claim('jti-1', $expiry));
        self::assertTrue($store->isTokenRevoked('jti-1'), 'a claimed token is consumed');
    }

    #[Test]
    public function revokeAllCutsOffEarlierSecondsOnly(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revokeAll('u-42');

        self::assertTrue($store->isRevoked('jti-1', 'u-42', self::NOW - 1));
        self::assertFalse($store->isRevoked('jti-1', 'u-42', self::NOW));
        self::assertFalse($store->isRevoked('jti-1', 'u-7', self::NOW - 1));
        self::assertFalse($store->isTokenRevoked('jti-1'));

        $clock->advance(2_592_000 + JwtValidationPolicy::MAX_CLOCK_SKEW - 1);
        self::assertTrue($store->isRevoked('jti-1', 'u-42', self::NOW - 1));
        $clock->advance(1);
        self::assertFalse($store->isRevoked('jti-1', 'u-42', self::NOW - 1), 'the cut-off lasts as long as the longest token is accepted');
    }

    #[Test]
    public function familiesAreRevokedAsLongAsTheLongestToken(): void
    {
        $clock = new SteppingClock(self::NOW);
        $store = new RevocationStore(new InMemoryCounterStore($clock), $clock);
        $store->revokeFamily('fam-1');

        self::assertTrue($store->isFamilyRevoked('fam-1'));
        self::assertFalse($store->isFamilyRevoked('fam-2'));
        $clock->advance(2_592_000 + JwtValidationPolicy::MAX_CLOCK_SKEW - 1);
        self::assertTrue($store->isFamilyRevoked('fam-1'));
        $clock->advance(1);
        self::assertFalse($store->isFamilyRevoked('fam-1'));
    }

    #[Test]
    public function keysAreHashed(): void
    {
        $counters = new RecordingCounterStore(new SteppingClock(self::NOW));
        $store = new RevocationStore($counters, new SteppingClock(self::NOW));
        $store->revokeAll('ana@example.com');
        $store->revokeFamily('fam-1');
        $store->revoke('jti-1', new \DateTimeImmutable('@' . (self::NOW + 60)));

        self::assertSame(
            ['auth.revoked.subject.' . hash('sha256', 'ana@example.com'), 'auth.revoked.family.' . hash('sha256', 'fam-1'), 'auth.revoked.token.' . hash('sha256', 'jti-1')],
            $counters->keys,
        );
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $store = new RevocationStore(new InMemoryCounterStore());
        $store->revokeAll('u-42');

        self::assertTrue($store->isRevoked('jti-1', 'u-42', time() - 10));
    }
}
