<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Mfa;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
use KaririCode\Authenticator\Core\Mfa\MfaProviders;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Tests\Fixture\FakeMfaProvider;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\InMemoryOpaqueTokenStorage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MfaChallengesTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    public function testChallengeKeepsTheIdentityOnTheServer(): void
    {
        $storage = new InMemoryOpaqueTokenStorage();
        $token = (new MfaChallenges($storage, 300, new FrozenClock(self::NOW)))->issue(self::identity());

        self::assertMatchesRegularExpression('/\Akmc_[0-9a-f]{64}\z/', $token->value);
        self::assertSame(TokenType::Opaque, $token->type);
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 300)), $token->expiresAt);
        self::assertEquals([hash('sha256', $token->value) => [self::identity(), $token->expiresAt]], $storage->tokens);
    }

    public function testPendingReadsAndRedeemEndsTheChallenge(): void
    {
        $challenges = new MfaChallenges(new InMemoryOpaqueTokenStorage(), clock: new FrozenClock(self::NOW));
        $token = $challenges->issue(self::identity())->value;

        self::assertEquals(self::identity(), $challenges->pending($token));
        self::assertEquals(self::identity(), $challenges->pending($token));
        self::assertEquals(self::identity(), $challenges->redeem($token));
        self::assertNull($challenges->redeem($token));
        self::assertNull($challenges->pending($token));
    }

    public function testOnlyChallengeTokensAreRead(): void
    {
        $storage = new InMemoryOpaqueTokenStorage();
        $storage->store(hash('sha256', 'kss_session'), self::identity(), new \DateTimeImmutable('@' . (self::NOW + 60)));
        $challenges = new MfaChallenges($storage, clock: new FrozenClock(self::NOW));

        self::assertNull($challenges->pending('kss_session'));
        self::assertNull($challenges->redeem('kss_session'));
        self::assertArrayHasKey(hash('sha256', 'kss_session'), $storage->tokens);
    }

    public function testDefaultsLastFiveMinutesOnTheSystemClock(): void
    {
        $before = time();
        $token = (new MfaChallenges(new InMemoryOpaqueTokenStorage()))->issue(self::identity());

        self::assertGreaterThanOrEqual($before + 300, $token->expiresAt->getTimestamp());
        self::assertLessThanOrEqual(time() + 300, $token->expiresAt->getTimestamp());
    }

    #[DataProvider('lifetimes')]
    public function testLifetimeMustStayWithinBounds(int $seconds, bool $valid): void
    {
        if (!$valid) {
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionCode(ConfigurationException::INVALID_POLICY);
            $this->expectExceptionMessage(sprintf('MfaChallenges: the lifetime must be between 60 and 900 seconds, %d given', $seconds));
        }

        $token = (new MfaChallenges(new InMemoryOpaqueTokenStorage(), $seconds, new FrozenClock(self::NOW)))->issue(self::identity());

        self::assertSame(self::NOW + $seconds, $token->expiresAt->getTimestamp());
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function lifetimes(): iterable
    {
        yield 'shortest' => [60, true];
        yield 'longest' => [900, true];
        yield 'too short' => [59, false];
        yield 'too long' => [901, false];
    }

    public function testProvidersAreFoundByMethodAndListedForASubject(): void
    {
        $totp = new FakeMfaProvider(MfaMethod::Totp, ['u-1', 'u-2']);
        $codes = new FakeMfaProvider(MfaMethod::BackupCode, ['u-1']);
        $providers = new MfaProviders($totp, $codes);

        self::assertSame($totp, $providers->find(MfaMethod::Totp));
        self::assertNull($providers->find(MfaMethod::Sms));
        self::assertSame([MfaMethod::Totp, MfaMethod::BackupCode], $providers->enrolled('u-1'));
        self::assertSame([MfaMethod::Totp], $providers->enrolled('u-2'));
        self::assertSame([], $providers->enrolled('u-3'));
    }

    public function testTwoProvidersForOneMethodAreRefused(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionCode(ConfigurationException::INVALID_VALUE);
        $this->expectExceptionMessage('MfaProviders: two providers serve Totp');

        new MfaProviders(new FakeMfaProvider(MfaMethod::Totp), new FakeMfaProvider(MfaMethod::Totp));
    }

    private static function identity(): Identity
    {
        return new Identity('u-1', AuthenticationScheme::Password, ['admin'], [], ['auth_time' => self::NOW]);
    }
}
