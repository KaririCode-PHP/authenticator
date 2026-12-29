<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Token;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\PurposeTokens;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PurposeTokensTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private RevocationStore $revocations;

    private PurposeTokens $purposes;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->revocations = new RevocationStore(new InMemoryCounterStore($this->clock), $this->clock);
        $issuer = new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32)), 'https://auth.example.com', 'https://app.example.com', $this->clock);
        $this->purposes = new PurposeTokens($issuer, $this->revocations);
    }

    #[Test]
    public function tokenIsConsumedOnce(): void
    {
        $token = $this->purposes->issue(TokenType::PasswordReset, 'u-42', 3600);

        $first = $this->purposes->consume($token->value, TokenType::PasswordReset);
        self::assertTrue($first->valid);
        self::assertSame('u-42', $first->claims['sub']);

        $second = $this->purposes->consume($token->value, TokenType::PasswordReset);
        self::assertFalse($second->valid);
        self::assertSame(FailureReason::Revoked, $second->reason);
    }

    /** The validator accepts the token until its exp plus the clock skew of 30 s. */
    #[Test]
    #[Group('fail-closed')]
    public function aConsumedTokenIsRefusedWithinTheClockSkew(): void
    {
        $token = $this->purposes->issue(TokenType::PasswordReset, 'u-42', 900)->value;
        self::assertTrue($this->purposes->consume($token, TokenType::PasswordReset)->valid);

        foreach ([900, 29] as $seconds) {
            $this->clock->advance($seconds);
            self::assertSame(FailureReason::Revoked, $this->purposes->consume($token, TokenType::PasswordReset)->reason);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function claimRaceLeavesOneWinner(): void
    {
        // Another request consumed the token between this one's check and its claim.
        $raced = new class implements CounterStore {
            public function increment(string $key, int $by, int $ttlSeconds): int
            {
                return 2;
            }

            public function get(string $key): int
            {
                return 0;
            }

            public function put(string $key, int $value, int $ttlSeconds): void {}

            public function delete(string $key): void {}
        };
        $issuer = new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32)), 'https://auth.example.com', 'https://app.example.com', $this->clock);
        $purposes = new PurposeTokens($issuer, new RevocationStore($raced, $this->clock));

        $result = $purposes->consume($purposes->issue(TokenType::LoginLink, 'u-42', 900)->value, TokenType::LoginLink);

        self::assertSame(FailureReason::Revoked, $result->reason);
        self::assertSame('The token was already used', $result->detail);
    }

    #[Test]
    #[Group('fail-closed')]
    public function purposesDoNotOpenEachOther(): void
    {
        $reset = $this->purposes->issue(TokenType::PasswordReset, 'u-42', 3600)->value;

        self::assertSame(FailureReason::InvalidTokenType, $this->purposes->consume($reset, TokenType::LoginLink)->reason);
        self::assertSame(FailureReason::InvalidTokenType, $this->purposes->consume($reset, TokenType::EmailVerification)->reason);
        self::assertTrue($this->purposes->consume($reset, TokenType::PasswordReset)->valid, 'the wrong attempts did not consume it');
    }

    #[Test]
    #[Group('fail-closed')]
    public function revokeAllInvalidatesPendingTokens(): void
    {
        $token = $this->purposes->issue(TokenType::EmailVerification, 'u-42', 86400)->value;
        $this->clock->advance(1);
        $this->revocations->revokeAll('u-42');

        self::assertSame(FailureReason::Revoked, $this->purposes->consume($token, TokenType::EmailVerification)->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function expiredTokenFails(): void
    {
        $token = $this->purposes->issue(TokenType::LoginLink, 'u-42', 900)->value;
        $this->clock->advance(900 + 30);

        self::assertSame(FailureReason::Expired, $this->purposes->consume($token, TokenType::LoginLink)->reason);
    }

    #[Test]
    public function accessAndRefreshAreNotPurposes(): void
    {
        foreach ([TokenType::Jwt, TokenType::Refresh, TokenType::Opaque] as $type) {
            foreach ([fn(): mixed => $this->purposes->issue($type, 'u-42', 60), fn(): mixed => $this->purposes->consume('x', $type)] as $call) {
                try {
                    $call();
                    self::fail('expected a refusal for ' . $type->name);
                } catch (ConfigurationException $refused) {
                    self::assertSame('PurposeTokens: the token type is not a single-use purpose', $refused->getMessage());
                }
            }
        }
    }
}
