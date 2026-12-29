<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Token;

use KaririCode\Authenticator\Contract\UserProvider;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\JwtTokens;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\TokenRevokedException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\InMemoryUserProvider;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class JwtTokensTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private JwtIssuer $issuer;

    private RevocationStore $revocations;

    private InMemoryUserProvider $users;

    private JwtTokens $tokens;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->issuer = new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32), keyId: 'k1'), 'https://auth.example.com', 'https://api.example.com', $this->clock);
        $this->revocations = new RevocationStore(new InMemoryCounterStore($this->clock), $this->clock);
        $this->users = new InMemoryUserProvider(['ana' => new UserAccount('u-42', roles: ['editor'], claims: ['tid' => 't-1', 'email' => 'ana@example.com', 'phone' => '555'])]);
        $this->tokens = new JwtTokens($this->issuer, $this->revocations, $this->users, new TokenPolicy(accessSeconds: 900, refreshSeconds: 3600));
    }

    #[Test]
    public function pairCarriesTheAccessClaimsAndAFamily(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $access = self::payload($pair->accessToken);
        $refresh = self::payload($pair->refreshToken);

        self::assertSame(['editor'], $access['roles']);
        self::assertSame('read write', $access['scope']);
        self::assertSame(['t-1', 'ana@example.com', self::NOW - 60], [$access['tid'], $access['email'], $access['auth_time']]);
        self::assertArrayNotHasKey('phone', $access, 'only the listed claims are copied');
        self::assertSame(self::NOW + 900, $access['exp']);
        self::assertSame(self::NOW + 3600, $refresh['exp']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', (string) $refresh['fam']);
        self::assertSame(self::NOW - 60, $refresh['auth_time']);
        self::assertArrayNotHasKey('roles', $refresh);
        self::assertSame([TokenType::Jwt, TokenType::Refresh], [$pair->accessToken->type, $pair->refreshToken->type]);
        self::assertNotSame($refresh['fam'], self::payload($this->tokens->issuePair(self::identity())->refreshToken)['fam']);
    }

    #[Test]
    public function identityWithoutScopesOrAuthTimeLeavesThemOut(): void
    {
        $pair = $this->tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password, ['editor']));

        self::assertArrayNotHasKey('scope', self::payload($pair->accessToken));
        self::assertArrayNotHasKey('auth_time', self::payload($pair->refreshToken));
    }

    #[Test]
    public function accessValidatorAcceptsAccessTokensOnly(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $validator = $this->tokens->accessTokenValidator();

        self::assertTrue($validator->validate(new BearerToken($pair->accessToken->value))->valid);
        self::assertSame(FailureReason::InvalidTokenType, $validator->validate(new BearerToken($pair->refreshToken->value))->reason);
    }

    #[Test]
    public function refreshRotatesWithinTheFamilyAndReadsTheAccountAgain(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $this->users->accounts['ana'] = new UserAccount('u-42', roles: ['viewer'], claims: ['tid' => 't-1']);
        $this->clock->advance(10);

        $result = $this->tokens->refresh($pair->refreshToken->value);

        self::assertTrue($result->isSuccess());
        self::assertNull($result->failure);
        $tokens = $result->tokens ?? self::fail('expected tokens');
        $access = self::payload($tokens->accessToken);
        self::assertSame(['viewer'], $access['roles'], 'roles come from the account now');
        self::assertSame(self::NOW - 60, $access['auth_time'], 'the login instant travels with the family');
        self::assertSame(self::payload($pair->refreshToken)['fam'], self::payload($tokens->refreshToken)['fam']);
        self::assertNotSame($pair->refreshToken->jti, $tokens->refreshToken->jti);
    }

    #[Test]
    #[Group('fail-closed')]
    public function refreshTokenUsedTwiceRevokesItsFamily(): void
    {
        $first = $this->tokens->issuePair(self::identity())->refreshToken->value;
        $second = $this->tokens->refresh($first)->tokens?->refreshToken->value ?? self::fail('expected tokens');

        $replay = $this->tokens->refresh($first);
        self::assertInstanceOf(TokenRevokedException::class, $replay->failure);
        self::assertSame(TokenRevokedException::CODE, $replay->failure->getCode());
        self::assertNull($replay->tokens);

        $afterTheft = $this->tokens->refresh($second);
        self::assertSame(TokenRevokedException::CODE, $afterTheft->failure?->getCode(), 'the whole family is revoked');
    }

    #[Test]
    #[Group('fail-closed')]
    public function refreshFailsForAnInvalidToken(): void
    {
        $pair = $this->tokens->issuePair(self::identity());

        $wrongType = $this->tokens->refresh($pair->accessToken->value)->failure;
        self::assertInstanceOf(AuthenticationException::class, $wrongType);
        self::assertSame(FailureReason::InvalidTokenType, $wrongType->reason);

        $this->clock->advance(3600 + 30);
        self::assertSame(FailureReason::Expired, self::reason($this->tokens->refresh($pair->refreshToken->value)->failure));
        self::assertSame(FailureReason::MalformedCredential, self::reason($this->tokens->refresh('nope')->failure));
    }

    #[Test]
    public function refreshAfterARevokeAllIsRevokedNotReuse(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $this->clock->advance(1);
        $this->tokens->revokeAll('u-42');

        self::assertSame(FailureReason::Revoked, self::reason($this->tokens->refresh($pair->refreshToken->value)->failure));
        self::assertFalse($this->revocations->isFamilyRevoked((string) self::payload($pair->refreshToken)['fam']));
        self::assertTrue($this->tokens->refresh($this->tokens->issuePair(self::identity())->refreshToken->value)->isSuccess(), 'tokens issued from that second on pass');
    }

    #[Test]
    #[Group('fail-closed')]
    public function refreshFailsWhenTheAccountIsGone(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $this->users->accounts = [];

        $failure = $this->tokens->refresh($pair->refreshToken->value)->failure;

        self::assertInstanceOf(LoginFailedException::class, $failure);
        self::assertSame(AccountNotFoundException::CODE, $failure->getCode());
    }

    #[Test]
    #[Group('fail-closed')]
    public function refreshTokenWithoutAFamilyIsMalformed(): void
    {
        $token = $this->issuer->issue(TokenType::Refresh, 'u-42', [], 600)->value;

        self::assertSame(FailureReason::MalformedCredential, self::reason($this->tokens->refresh($token)->failure));
    }

    #[Test]
    #[Group('fail-closed')]
    public function refreshTokenWithoutASubjectIsMalformed(): void
    {
        $token = $this->issuer->issue(TokenType::Refresh, '', ['fam' => 'f1'], 600)->value;

        self::assertSame(FailureReason::MalformedCredential, self::reason($this->tokens->refresh($token)->failure));
    }

    #[Test]
    public function refreshWithoutAuthTimeUsesTheTokenIssueInstant(): void
    {
        $refresh = $this->tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password))->refreshToken->value;
        $this->clock->advance(5);

        $tokens = $this->tokens->refresh($refresh)->tokens ?? self::fail('expected tokens');

        self::assertSame(self::NOW, self::payload($tokens->accessToken)['auth_time']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function revokedTokenFailsAtTheEdge(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $this->tokens->revoke($pair->accessToken);

        self::assertSame(FailureReason::Revoked, $this->tokens->accessTokenValidator()->validate(new BearerToken($pair->accessToken->value))->reason);

        $this->tokens->revoke($pair->refreshToken);
        self::assertSame(TokenRevokedException::CODE, $this->tokens->refresh($pair->refreshToken->value)->failure?->getCode());
    }

    /** The validator accepts the token until its exp plus the clock skew of 30 s. */
    #[Test]
    #[Group('fail-closed')]
    public function aRevokedTokenIsRefusedWithinTheClockSkew(): void
    {
        $access = $this->tokens->issuePair(self::identity())->accessToken;
        $this->tokens->revoke($access);

        foreach ([900, 29] as $seconds) {
            $this->clock->advance($seconds);
            self::assertSame(FailureReason::Revoked, $this->tokens->accessTokenValidator()->validate(new BearerToken($access->value))->reason);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function aRevokedOrRotatedRefreshTokenGivesNoPairWithinTheClockSkew(): void
    {
        $revoked = $this->tokens->issuePair(self::identity())->refreshToken;
        $rotated = $this->tokens->issuePair(self::identity())->refreshToken;
        $this->tokens->revoke($revoked);
        self::assertTrue($this->tokens->refresh($rotated->value)->isSuccess());

        foreach ([3600, 29] as $seconds) {
            $this->clock->advance($seconds);

            foreach ([$revoked, $rotated] as $token) {
                self::assertSame(TokenRevokedException::CODE, $this->tokens->refresh($token->value)->failure?->getCode());
            }
        }

        self::assertTrue($this->revocations->isFamilyRevoked((string) self::payload($rotated)['fam']), 'the reuse ends the family');
    }

    #[Test]
    #[Group('fail-closed')]
    public function revokeAllCoversATokenOfTheLongestLifetimeWithinTheClockSkew(): void
    {
        $tokens = new JwtTokens($this->issuer, $this->revocations, $this->users, new TokenPolicy(accessSeconds: 900, refreshSeconds: TokenPolicy::MAX_LIFETIME_SECONDS));
        $refresh = $tokens->issuePair(self::identity())->refreshToken->value;
        $this->clock->advance(1);
        $this->revocations->revokeAll('u-42');
        $this->clock->advance(TokenPolicy::MAX_LIFETIME_SECONDS + 28);

        self::assertSame(FailureReason::Revoked, self::reason($tokens->refresh($refresh)->failure));
    }

    #[Test]
    #[Group('fail-closed')]
    public function revokeAllInvalidatesEarlierAccessTokens(): void
    {
        $old = $this->tokens->issuePair(self::identity())->accessToken->value;
        $this->clock->advance(1);
        $this->tokens->revokeAll('u-42');

        self::assertSame(FailureReason::Revoked, $this->tokens->accessTokenValidator()->validate(new BearerToken($old))->reason);
    }

    #[Test]
    public function tokenWithoutAJtiCannotBeRevoked(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('JwtTokens: the token needs a jti (ADR-003)');

        $this->tokens->revoke(new AuthToken('kat_x', TokenType::Opaque, new \DateTimeImmutable('@' . self::NOW)));
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private static function identity(): Identity
    {
        return new Identity(
            subject: 'u-42',
            scheme: AuthenticationScheme::Password,
            roles: ['editor'],
            scopes: ['read', 'write'],
            claims: ['tid' => 't-1', 'email' => 'ana@example.com', 'auth_time' => self::NOW - 60, 'phone' => '555'],
        );
    }

    /**
     * @return array<string, mixed>
     */
    private static function payload(AuthToken $token): array
    {
        $payload = json_decode((string) base64_decode(strtr(explode('.', $token->value)[1], '-_', '+/')), true);
        \assert(is_array($payload));

        /** @var array<string, mixed> */
        return $payload;
    }

    private static function reason(mixed $failure): ?FailureReason
    {
        return $failure instanceof AuthenticationException ? $failure->reason : null;
    }

    /** ADR-016: the token is claimed once the account is known, so an outage does not read as a theft. */
    #[Test]
    public function aFailingUserStoreLeavesTheRefreshTokenUsable(): void
    {
        $refresh = $this->tokens->issuePair(self::identity())->refreshToken->value;
        $down = $this->createStub(UserProvider::class);
        $down->method('findBySubject')->willThrowException(new \RuntimeException('connection lost'));

        try {
            (new JwtTokens($this->issuer, $this->revocations, $down))->refresh($refresh);
            self::fail('expected the failure of the store');
        } catch (\RuntimeException $failure) {
            self::assertSame('connection lost', $failure->getMessage());
        }

        self::assertTrue($this->tokens->refresh($refresh)->isSuccess(), 'the retry succeeds');
        self::assertSame(TokenRevokedException::CODE, $this->tokens->refresh($refresh)->failure?->getCode(), 'and the token is spent');
    }

    /** Two exchanges that both passed the checks: the claim lets one succeed and ends the family. */
    #[Test]
    #[Group('fail-closed')]
    public function aConcurrentExchangeLosesTheClaimAndRevokesTheFamily(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $racing = $this->createStub(UserProvider::class);
        $racing->method('findBySubject')->willReturnCallback(function () use ($pair): UserAccount {
            self::assertTrue($this->tokens->refresh($pair->refreshToken->value)->isSuccess());

            return new UserAccount('u-42');
        });

        $late = (new JwtTokens($this->issuer, $this->revocations, $racing))->refresh($pair->refreshToken->value);

        self::assertInstanceOf(TokenRevokedException::class, $late->failure);
        self::assertTrue($this->revocations->isFamilyRevoked((string) self::payload($pair->refreshToken)['fam']));
    }
}
