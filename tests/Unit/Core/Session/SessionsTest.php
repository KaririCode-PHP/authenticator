<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Session;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Session\Sessions;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Tests\Fixture\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\InterruptedTokenStorageFixture;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\SessionPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SessionsTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private InMemoryOpaqueTokenStorage $storage;

    private Sessions $sessions;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->storage = new InMemoryOpaqueTokenStorage();
        $this->sessions = new Sessions($this->storage, new SessionPolicy(idleSeconds: 600, absoluteSeconds: 1000), $this->clock);
    }

    #[Test]
    public function startStoresTheIdentityByHashWithItsStartTime(): void
    {
        $token = $this->sessions->start(self::identity([Sessions::STARTED_CLAIM => 5]));

        self::assertMatchesRegularExpression('/\Akss_[0-9a-f]{64}\z/', $token->value);
        self::assertSame(TokenType::Opaque, $token->type);
        self::assertEquals(self::at(600), $token->expiresAt);
        self::assertSame([hash('sha256', $token->value)], array_keys($this->storage->tokens));
        [$stored, $expiresAt] = $this->storage->tokens[hash('sha256', $token->value)];
        self::assertEquals(new Identity('u-1', AuthenticationScheme::Password, ['admin'], ['read'], ['tid' => 't-1', Sessions::STARTED_CLAIM => self::NOW]), $stored);
        self::assertEquals(self::at(600), $expiresAt);
        self::assertNotSame($token->value, $this->sessions->start(self::identity())->value);
    }

    #[Test]
    public function resumeRenewsTheIdleTimeoutUpToTheAbsoluteOne(): void
    {
        $token = $this->sessions->start(self::identity())->value;
        $hash = hash('sha256', $token);

        $this->clock->advance(300);
        self::assertSame('u-1', $this->sessions->resume($token)?->subject);
        self::assertEquals(self::at(900), $this->storage->tokens[$hash][1]);

        $this->clock->advance(300);
        self::assertSame('u-1', $this->sessions->resume($token)?->subject);
        self::assertEquals(self::at(1000), $this->storage->tokens[$hash][1]);
    }

    /** endAll() runs, from its start to its end, before each call that regenerate() makes to the storage. */
    #[Test]
    #[Group('fail-closed')]
    public function endAllLeavesNoSessionWhateverARegenerationIsDoing(): void
    {
        $before = 0;
        do {
            $token = $this->sessions->start(self::identity())->value;
            $storage = new InterruptedTokenStorageFixture($this->storage, ++$before, fn() => $this->sessions->endAll('u-1'));

            (new Sessions($storage, clock: $this->clock))->regenerate($token);

            self::assertSame($storage->calls < $before ? 1 : 0, count($this->storage->tokens), "endAll() ran before call {$before}");
            $this->storage->tokens = [];
        } while ($storage->calls >= $before);

        self::assertGreaterThan(3, $before);
    }

    #[Test]
    public function aStorageThatFailsDuringARegenerationLeavesTheSession(): void
    {
        $token = $this->sessions->start(self::identity())->value;
        $failing = new InterruptedTokenStorageFixture($this->storage, 2, static fn(): never => throw new \RuntimeException('connection lost'));

        try {
            (new Sessions($failing, clock: $this->clock))->regenerate($token);
            self::fail('expected the failure of the storage');
        } catch (\RuntimeException $failure) {
            self::assertSame('connection lost', $failure->getMessage());
        }

        self::assertNotNull($this->sessions->resume($token));
    }

    #[Test]
    #[Group('fail-closed')]
    public function twoRegenerationsOfOneSessionLeaveOneSession(): void
    {
        $before = 0;
        do {
            $token = $this->sessions->start(self::identity())->value;
            $next = [];
            $storage = new InterruptedTokenStorageFixture($this->storage, ++$before, function () use ($token, &$next): void {
                $next[] = $this->sessions->regenerate($token);
            });

            $next[] = (new Sessions($storage, clock: $this->clock))->regenerate($token);

            $alive = array_map(static fn(AuthToken $session): string => hash('sha256', $session->value), array_values(array_filter($next)));
            self::assertCount(1, $alive, "the other one ran before call {$before}");
            self::assertSame($alive, array_keys($this->storage->tokens));
            $this->storage->tokens = [];
        } while ($storage->calls >= $before);
    }

    #[Test]
    #[Group('fail-closed')]
    public function sessionEndsAtTheAbsoluteTimeout(): void
    {
        $token = $this->sessions->start(self::identity())->value;

        $this->clock->advance(999);
        self::assertNotNull($this->sessions->resume($token));

        $this->clock->advance(1);
        self::assertNull($this->sessions->resume($token));
        self::assertSame([], $this->storage->tokens);
    }

    #[Test]
    #[Group('fail-closed')]
    public function resumeAcceptsSessionTokensOnly(): void
    {
        $this->storage->store(hash('sha256', 'krm_other'), self::identity([Sessions::STARTED_CLAIM => self::NOW]), self::at(600));

        self::assertNull($this->sessions->resume('krm_other'));
        self::assertNull($this->sessions->resume('kss_unknown'));
        self::assertEquals(self::at(600), $this->storage->tokens[hash('sha256', 'krm_other')][1]);
    }

    #[Test]
    public function regenerateMovesTheSessionToANewToken(): void
    {
        $old = $this->sessions->start(self::identity())->value;
        $this->clock->advance(500);

        $new = $this->sessions->regenerate($old);

        self::assertNotNull($new);
        self::assertNotSame($old, $new->value);
        self::assertMatchesRegularExpression('/\Akss_[0-9a-f]{64}\z/', $new->value);
        self::assertEquals(self::at(1000), $new->expiresAt);
        self::assertNull($this->sessions->resume($old));
        self::assertSame(self::NOW, $this->sessions->resume($new->value)?->claim(Sessions::STARTED_CLAIM));
        self::assertNull($this->sessions->regenerate($old));
    }

    #[Test]
    #[Group('fail-closed')]
    public function regenerateAcceptsSessionTokensOnly(): void
    {
        $this->storage->store(hash('sha256', 'krm_other'), self::identity([Sessions::STARTED_CLAIM => self::NOW]), self::at(600));

        self::assertNull($this->sessions->regenerate('krm_other'));
        self::assertArrayHasKey(hash('sha256', 'krm_other'), $this->storage->tokens);
    }

    #[Test]
    public function endAndEndAll(): void
    {
        $first = $this->sessions->start(self::identity())->value;
        $second = $this->sessions->start(self::identity())->value;
        $other = $this->sessions->start(new Identity('u-2', AuthenticationScheme::Password))->value;

        $this->sessions->end($first);
        self::assertNull($this->sessions->resume($first));
        self::assertNotNull($this->sessions->resume($second));

        $this->sessions->endAll('u-1');
        self::assertNull($this->sessions->resume($second));
        self::assertSame('u-2', $this->sessions->resume($other)?->subject);
    }

    #[Test]
    public function defaultsUseThePolicyDefaultsAndTheSystemClock(): void
    {
        $storage = new InMemoryOpaqueTokenStorage();
        $before = time();
        $token = (new Sessions($storage))->start(self::identity());

        $started = $storage->tokens[hash('sha256', $token->value)][0]->claim(Sessions::STARTED_CLAIM);
        self::assertIsInt($started);
        self::assertGreaterThanOrEqual($before, $started);
        self::assertSame($started + 1800, $token->expiresAt->getTimestamp());
        self::assertSame([1800, 86400], [(new SessionPolicy())->idleSeconds, (new SessionPolicy())->absoluteSeconds]);
    }

    #[DataProvider('validPolicies')]
    #[Test]
    public function policyAcceptsItsBounds(int $idle, int $absolute): void
    {
        $policy = new SessionPolicy($idle, $absolute);

        self::assertSame([$idle, $absolute], [$policy->idleSeconds, $policy->absoluteSeconds]);
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function validPolicies(): iterable
    {
        yield 'shortest' => [60, 60];
        yield 'longest' => [2_592_000, 2_592_000];
    }

    #[DataProvider('invalidPolicies')]
    #[Test]
    public function policyRefusesTimeoutsOutOfBounds(int $idle, int $absolute): void
    {
        $this->expectException(InvalidPolicyException::class);
        $this->expectExceptionCode(InvalidPolicyException::CODE);
        $this->expectExceptionMessage('SessionPolicy: the timeouts need 60 <= idle <= absolute <= 2592000 seconds');

        new SessionPolicy($idle, $absolute);
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function invalidPolicies(): iterable
    {
        yield 'idle too short' => [59, 86400];
        yield 'idle past the absolute timeout' => [3601, 3600];
        yield 'absolute too long' => [1800, 2_592_001];
    }

    /**
     * @param array<string, mixed> $extra
     */
    private static function identity(array $extra = []): Identity
    {
        return new Identity('u-1', AuthenticationScheme::Password, ['admin'], ['read'], ['tid' => 't-1', ...$extra]);
    }

    private static function at(int $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (self::NOW + $seconds));
    }
}
