<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\ValueObject;

use KaririCode\Authenticator\Core\Result\RefreshResult;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPair;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class TokenValueTest extends TestCase
{
    // ── AuthToken ────────────────────────────────────────────────────────

    #[Test]
    public function tokenKnowsItsRemainingLifetimeAndHidesItsValue(): void
    {
        $token = new AuthToken('secret-value', TokenType::Jwt, new \DateTimeImmutable('@1000'), 'jti-1');

        self::assertSame(400, $token->remainingSeconds(new \DateTimeImmutable('@600')));
        self::assertSame(0, $token->remainingSeconds(new \DateTimeImmutable('@1001')));
        self::assertSame(['type' => 'Jwt', 'expiresAt' => '1970-01-01T00:16:40+00:00', 'jti' => 'jti-1', 'value' => '[REDACTED]'], $token->__debugInfo());
    }

    /**
     * @return iterable<string, array{string, TokenType, ?string, ?string}>
     */
    public static function tokens(): iterable
    {
        yield 'empty value' => ['', TokenType::Opaque, null, 'AuthToken: the value must not be empty'];
        yield 'JWT without jti' => ['v', TokenType::Jwt, null, 'AuthToken: the token needs a jti (ADR-003)'];
        yield 'refresh with empty jti' => ['v', TokenType::Refresh, '', 'AuthToken: the token needs a jti (ADR-003)'];
        yield 'opaque without jti' => ['v', TokenType::Opaque, null, null];
        yield 'login link with jti' => ['v', TokenType::LoginLink, 'j', null];
    }

    #[DataProvider('tokens')]
    #[Test]
    public function tokenInvariants(string $value, TokenType $type, ?string $jti, ?string $problem): void
    {
        if ($problem !== null) {
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionMessage($problem);
        }

        self::assertSame($jti, (new AuthToken($value, $type, new \DateTimeImmutable(), $jti))->jti);
    }

    // ── TokenPair ────────────────────────────────────────────────────────

    #[Test]
    public function pairNeedsAnAccessTokenThenARefreshToken(): void
    {
        $access = new AuthToken('a', TokenType::Jwt, new \DateTimeImmutable(), 'j1');
        $refresh = new AuthToken('r', TokenType::Refresh, new \DateTimeImmutable(), 'j2');

        self::assertSame($refresh, (new TokenPair($access, $refresh))->refreshToken);
        foreach ([[$refresh, $refresh], [$access, $access], [$refresh, $access]] as [$first, $second]) {
            try {
                new TokenPair($first, $second);
                self::fail('expected a refusal');
            } catch (ConfigurationException $refused) {
                self::assertSame('TokenPair: it needs an access token and a refresh token, in that order', $refused->getMessage());
            }
        }
    }

    // ── TokenPolicy ──────────────────────────────────────────────────────

    #[Test]
    public function policyDefaults(): void
    {
        $policy = new TokenPolicy();

        self::assertSame([900, 1_209_600, ['tid', 'email', 'auth_time']], [$policy->accessSeconds, $policy->refreshSeconds, $policy->copiedClaims]);
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function badLifetimes(): iterable
    {
        yield 'zero access' => [0, 60];
        yield 'access equal to refresh' => [60, 60];
        yield 'access longer than refresh' => [61, 60];
        yield 'refresh past thirty days' => [60, 2_592_001];
    }

    #[DataProvider('badLifetimes')]
    #[Test]
    public function lifetimesAreOrderedAndBounded(int $access, int $refresh): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('TokenPolicy: the lifetimes need 1 <= access < refresh <= 2592000 seconds');

        new TokenPolicy($access, $refresh);
    }

    #[Test]
    public function lifetimeBoundsThemselvesAreAccepted(): void
    {
        $policy = new TokenPolicy(1, 2_592_000);

        self::assertSame([1, 2_592_000], [$policy->accessSeconds, $policy->refreshSeconds]);
    }

    #[Test]
    public function registeredClaimsCannotBeCopied(): void
    {
        try {
            new TokenPolicy(copiedClaims: ['email', 'sub', 'exp']);
            self::fail('expected a refusal');
        } catch (InvalidPolicyException $refused) {
            self::assertSame(['TokenPolicy: a claim the issuer sets cannot be copied', 'sub'], [$refused->getMessage(), $refused->claim]);
        }
    }

    // ── RefreshResult and TokenType ──────────────────────────────────────

    #[Test]
    public function refreshResultHoldsEitherTokensOrAFailure(): void
    {
        $pair = new TokenPair(new AuthToken('a', TokenType::Jwt, new \DateTimeImmutable(), 'j1'), new AuthToken('r', TokenType::Refresh, new \DateTimeImmutable(), 'j2'));
        $failure = AccountNotFoundException::forPrincipal();

        self::assertSame([$pair, null, true], [RefreshResult::succeeded($pair)->tokens, RefreshResult::succeeded($pair)->failure, RefreshResult::succeeded($pair)->isSuccess()]);
        self::assertSame([null, $failure, false], [RefreshResult::failed($failure)->tokens, RefreshResult::failed($failure)->failure, RefreshResult::failed($failure)->isSuccess()]);
    }

    #[Test]
    public function eachJwtPurposeHasItsOwnType(): void
    {
        self::assertSame(
            ['at+jwt', null, 'refresh+jwt', 'password-reset+jwt', 'email-verification+jwt', 'login-link+jwt'],
            array_map(static fn(TokenType $type): ?string => $type->jwtType(), TokenType::cases()),
        );
    }
}
