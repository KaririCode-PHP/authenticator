<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Token;

use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\RefreshResult;
use KaririCode\Authenticator\Core\Token\OpaqueTokens;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Tests\Fixture\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\InterruptedTokenStorageFixture;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class OpaqueTokensTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private InMemoryOpaqueTokenStorage $storage;

    private OpaqueTokens $tokens;

    protected function setUp(): void
    {
        $this->storage = new InMemoryOpaqueTokenStorage();
        $this->tokens = new OpaqueTokens($this->storage, new TokenPolicy(accessSeconds: 900, refreshSeconds: 3600), new SteppingClock(self::NOW));
    }

    #[Test]
    public function pairIsRandomPrefixedAndStoredByHashOnly(): void
    {
        $pair = $this->tokens->issuePair(self::identity());

        self::assertMatchesRegularExpression('/\Akat_[0-9a-f]{64}\z/', $pair->accessToken->value);
        self::assertMatchesRegularExpression('/\Akrt_[0-9a-f]{64}\z/', $pair->refreshToken->value);
        self::assertSame([TokenType::Opaque, TokenType::Refresh], [$pair->accessToken->type, $pair->refreshToken->type]);
        self::assertNull($pair->accessToken->jti);
        self::assertSame(substr(hash('sha256', $pair->refreshToken->value), 0, 32), $pair->refreshToken->jti);
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 900)), $pair->accessToken->expiresAt);
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 3600)), $pair->refreshToken->expiresAt);
        self::assertSame([hash('sha256', $pair->accessToken->value), hash('sha256', $pair->refreshToken->value)], array_keys($this->storage->tokens));
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 900)), $this->storage->tokens[hash('sha256', $pair->accessToken->value)][1]);
    }

    #[Test]
    public function refreshConsumesTheTokenOnce(): void
    {
        $refresh = $this->tokens->issuePair(self::identity())->refreshToken->value;

        $result = $this->tokens->refresh($refresh);
        self::assertTrue($result->isSuccess());
        self::assertSame('u-42', $this->storage->find(hash('sha256', $result->tokens?->accessToken->value ?? ''))?->subject);

        $again = $this->tokens->refresh($refresh)->failure;
        self::assertInstanceOf(AuthenticationException::class, $again);
        self::assertSame(FailureReason::InvalidCredentials, $again->reason);
    }

    /** revokeAll() runs, from its start to its end, before each call that refresh() makes to the storage. */
    #[Test]
    #[Group('fail-closed')]
    public function revokeAllLeavesNoTokenWhateverARefreshIsDoing(): void
    {
        $before = 0;
        do {
            $refresh = $this->tokens->issuePair(self::identity())->refreshToken->value;
            $storage = new InterruptedTokenStorageFixture($this->storage, ++$before, fn() => $this->tokens->revokeAll('u-42'));

            (new OpaqueTokens($storage))->refresh($refresh);

            self::assertSame($storage->calls >= $before, $this->storage->tokens === [], "revokeAll() ran before call {$before}");
            $this->storage->tokens = [];
        } while ($storage->calls >= $before);

        self::assertGreaterThan(4, $before);
    }

    #[Test]
    public function aStorageThatFailsDuringARefreshLeavesTheRefreshToken(): void
    {
        $refresh = $this->tokens->issuePair(self::identity())->refreshToken->value;
        $failing = new InterruptedTokenStorageFixture($this->storage, 2, static fn(): never => throw new \RuntimeException('connection lost'));

        try {
            (new OpaqueTokens($failing))->refresh($refresh);
            self::fail('expected the failure of the storage');
        } catch (\RuntimeException $failure) {
            self::assertSame('connection lost', $failure->getMessage());
        }

        self::assertTrue($this->tokens->refresh($refresh)->isSuccess());
    }

    #[Test]
    #[Group('fail-closed')]
    public function twoRefreshesWithOneTokenLeaveOnePair(): void
    {
        $before = 0;
        do {
            $refresh = $this->tokens->issuePair(self::identity())->refreshToken->value;
            $this->storage->tokens = array_slice($this->storage->tokens, 1);
            $results = [];
            $storage = new InterruptedTokenStorageFixture($this->storage, ++$before, function () use ($refresh, &$results): void {
                $results[] = $this->tokens->refresh($refresh);
            });

            $results[] = (new OpaqueTokens($storage))->refresh($refresh);

            self::assertCount(1, array_filter($results, static fn(RefreshResult $result): bool => $result->isSuccess()), "the other one ran before call {$before}");
            self::assertCount(2, $this->storage->tokens);
            $this->storage->tokens = [];
        } while ($storage->calls >= $before);
    }

    #[Test]
    #[Group('fail-closed')]
    public function accessTokenCannotRefresh(): void
    {
        $pair = $this->tokens->issuePair(self::identity());

        self::assertFalse($this->tokens->refresh($pair->accessToken->value)->isSuccess());
        self::assertArrayHasKey(hash('sha256', $pair->accessToken->value), $this->storage->tokens, 'a refused refresh consumes nothing');
    }

    #[Test]
    public function revokeAndRevokeAllRemoveTokens(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $other = $this->tokens->issuePair(new Identity('u-7', AuthenticationScheme::Password));

        $this->tokens->revoke($pair->accessToken);
        self::assertNull($this->storage->find(hash('sha256', $pair->accessToken->value)));
        self::assertNotNull($this->storage->find(hash('sha256', $pair->refreshToken->value)));

        $this->tokens->revokeAll('u-42');
        self::assertNull($this->storage->find(hash('sha256', $pair->refreshToken->value)));
        self::assertNotNull($this->storage->find(hash('sha256', $other->accessToken->value)));
    }

    #[Test]
    public function validatorReadsTheStoredIdentity(): void
    {
        $pair = $this->tokens->issuePair(self::identity());
        $validator = $this->tokens->accessTokenValidator();

        self::assertTrue($validator->supports(new BearerToken($pair->accessToken->value)));
        self::assertFalse($validator->supports(new BearerToken($pair->refreshToken->value)));
        self::assertFalse($validator->supports(new BearerToken('eyJ.eyJ.sig')));
        self::assertFalse($validator->supports(new ApiKeyCredential('kat_x')));

        $result = $validator->validate(new BearerToken($pair->accessToken->value));
        self::assertTrue($result->valid);
        self::assertSame(['tid' => 't-1', 'sub' => 'u-42', 'roles' => ['editor'], 'scopes' => ['read']], $result->claims);
    }

    #[Test]
    #[Group('fail-closed')]
    public function validatorRefusesUnknownAndForeignTokens(): void
    {
        $validator = $this->tokens->accessTokenValidator();

        $unknown = $validator->validate(new BearerToken('kat_' . str_repeat('0', 64)));
        self::assertSame(FailureReason::InvalidCredentials, $unknown->reason);
        self::assertSame(FailureReason::MalformedCredential, $validator->validate(new BearerToken('krt_x'))->reason);
        self::assertSame(FailureReason::MalformedCredential, $validator->validate(new ApiKeyCredential('kat_x'))->reason);
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $pair = (new OpaqueTokens(new InMemoryOpaqueTokenStorage()))->issuePair(self::identity());

        self::assertEqualsWithDelta(time() + 900, $pair->accessToken->expiresAt->getTimestamp(), 5);
    }

    private static function identity(): Identity
    {
        return new Identity('u-42', AuthenticationScheme::Password, ['editor'], ['read'], ['tid' => 't-1']);
    }
}
