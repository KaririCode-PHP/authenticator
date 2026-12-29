<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Session;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Session\TrustedDevices;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\InMemoryOpaqueTokenStorage as LaxStorage;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class TrustedDevicesTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private TrustedDevices $devices;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->devices = new TrustedDevices(new InMemoryOpaqueTokenStorage($this->clock), 3600, $this->clock);
    }

    #[Test]
    public function trustStoresARandomTokenByHash(): void
    {
        $storage = new LaxStorage();
        $token = (new TrustedDevices($storage, 3600, $this->clock))->trust(self::identity('u-1'));

        self::assertMatchesRegularExpression('/\Akdt_[0-9a-f]{64}\z/', $token->value);
        self::assertSame(TokenType::Opaque, $token->type);
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 3600)), $token->expiresAt);
        self::assertEquals([hash('sha256', $token->value) => [self::identity('u-1'), $token->expiresAt]], $storage->tokens);
    }

    #[Test]
    #[Group('fail-closed')]
    public function deviceVouchesForItsSubjectUntilItExpires(): void
    {
        $token = $this->devices->trust(self::identity('u-1'))->value;

        self::assertTrue($this->devices->isTrusted($token, 'u-1'));
        self::assertFalse($this->devices->isTrusted($token, 'u-2'));
        self::assertFalse($this->devices->isTrusted('kdt_unknown', 'u-1'));

        $this->clock->advance(3600);
        self::assertFalse($this->devices->isTrusted($token, 'u-1'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function onlyDeviceTokensAreAccepted(): void
    {
        $storage = new LaxStorage();
        $storage->store(hash('sha256', 'kss_session'), self::identity('u-1'), new \DateTimeImmutable('@' . (self::NOW + 60)));

        self::assertFalse((new TrustedDevices($storage, 3600, $this->clock))->isTrusted('kss_session', 'u-1'));
    }

    #[Test]
    public function forgetAndForgetAll(): void
    {
        $first = $this->devices->trust(self::identity('u-1'))->value;
        $second = $this->devices->trust(self::identity('u-1'))->value;
        $other = $this->devices->trust(self::identity('u-2'))->value;

        $this->devices->forget($first);
        self::assertFalse($this->devices->isTrusted($first, 'u-1'));
        self::assertTrue($this->devices->isTrusted($second, 'u-1'));

        $this->devices->forgetAll('u-1');
        self::assertFalse($this->devices->isTrusted($second, 'u-1'));
        self::assertTrue($this->devices->isTrusted($other, 'u-2'));
    }

    #[Test]
    public function defaultsLastThirtyDaysOnTheSystemClock(): void
    {
        $before = time();
        $token = (new TrustedDevices(new LaxStorage()))->trust(self::identity('u-1'));

        self::assertGreaterThanOrEqual($before + TokenPolicy::MAX_LIFETIME_SECONDS, $token->expiresAt->getTimestamp());
        self::assertLessThanOrEqual(time() + TokenPolicy::MAX_LIFETIME_SECONDS, $token->expiresAt->getTimestamp());
    }

    #[DataProvider('lifetimes')]
    #[Test]
    public function lifetimeMustStayWithinBounds(int $seconds, bool $valid): void
    {
        if (!$valid) {
            $this->expectException(InvalidPolicyException::class);
            $this->expectExceptionCode(InvalidPolicyException::CODE);
            $this->expectExceptionMessage('TrustedDevices: the lifetime (s) must be between 60 and 2592000');
        }

        $token = (new TrustedDevices(new LaxStorage(), $seconds, $this->clock))->trust(self::identity('u-1'));

        self::assertSame(self::NOW + $seconds, $token->expiresAt->getTimestamp());
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function lifetimes(): iterable
    {
        yield 'shortest' => [60, true];
        yield 'longest' => [TokenPolicy::MAX_LIFETIME_SECONDS, true];
        yield 'too short' => [59, false];
        yield 'too long' => [TokenPolicy::MAX_LIFETIME_SECONDS + 1, false];
    }

    private static function identity(string $subject): Identity
    {
        return new Identity($subject, AuthenticationScheme::Password);
    }
}
