<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Session;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Session\RememberMe;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\InMemoryOpaqueTokenStorage as LaxStorage;
use KaririCode\Authenticator\Tests\Fixture\InMemoryUserProvider;
use KaririCode\Authenticator\Tests\Fixture\InterruptedTokenStorageFixture;
use KaririCode\Authenticator\Tests\Fixture\RecordingCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\RememberMePolicy;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class RememberMeTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private SteppingClock $clock;

    private InMemoryOpaqueTokenStorage $storage;

    private RevocationStore $revocations;

    private RememberMe $rememberMe;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->storage = new InMemoryOpaqueTokenStorage($this->clock);
        $this->revocations = new RevocationStore(new InMemoryCounterStore($this->clock), $this->clock);
        $this->rememberMe = new RememberMe($this->storage, $this->revocations, new RememberMePolicy(lifetimeSeconds: 3600, graceSeconds: 30), $this->clock);
    }

    #[Test]
    public function issueStoresAFamilyTokenByHash(): void
    {
        $storage = new LaxStorage();
        $token = (new RememberMe($storage, $this->revocations, new RememberMePolicy(3600, 30), $this->clock))->issue(self::identity());

        self::assertMatchesRegularExpression('/\Akrm_[0-9a-f]{32}\.[0-9a-f]{64}\z/', $token->value);
        self::assertSame(TokenType::Opaque, $token->type);
        self::assertEquals(self::at(3600), $token->expiresAt);
        self::assertEquals([hash('sha256', $token->value) => [self::identity(), self::at(3600)]], $storage->tokens);
    }

    #[Test]
    public function restoreHandsOutTheNextTokenOfTheFamily(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;

        $restored = $this->rememberMe->restore($first);

        self::assertNotNull($restored);
        self::assertEquals(self::identity(), $restored->identity);
        self::assertNotSame($first, $restored->token->value);
        self::assertSame(self::family($first), self::family($restored->token->value));
        self::assertEquals(self::at(3600), $restored->token->expiresAt);
        self::assertNotNull($this->rememberMe->restore($restored->token->value));
    }

    #[Test]
    public function replacedTokenServesRequestsInFlightDuringTheGracePeriod(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;
        $next = $this->rememberMe->restore($first)?->token->value ?? '';

        $this->clock->advance(20);
        $parallel = $this->rememberMe->restore($first);

        self::assertNotNull($parallel);
        self::assertSame(self::family($first), self::family($parallel->token->value));
        self::assertNotNull($this->rememberMe->restore($next));
    }

    #[Test]
    #[Group('fail-closed')]
    public function theRolesAreThoseOfTheAccountWhenTheUsersAreGiven(): void
    {
        $users = new InMemoryUserProvider(['ana' => new UserAccount('u-1', roles: ['viewer'], claims: ['tid' => 't-2'])]);
        $login = new Identity('u-1', AuthenticationScheme::Password, ['admin'], [], ['tid' => 't-1', 'auth_time' => self::NOW - 60]);
        $first = $this->rememberMe->issue($login)->value;
        $this->clock->advance(10);

        $restored = $this->rememberMe->restore($first, $users);

        self::assertEquals(new Identity('u-1', AuthenticationScheme::Password, ['viewer'], [], ['tid' => 't-2', 'auth_time' => self::NOW - 60]), $restored?->identity);
        self::assertEquals($restored?->identity, $this->rememberMe->restore($restored->token->value ?? '')?->identity, 'the next token carries them on');
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAccountThatIsGoneIsNotRestored(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;

        self::assertNull($this->rememberMe->restore($first, new InMemoryUserProvider()));
        self::assertNotNull($this->rememberMe->restore($first, new InMemoryUserProvider(['ana' => new UserAccount('u-1')])), 'and its token was not replaced');
    }

    #[Test]
    public function withoutTheUsersTheIdentityIsThatOfTheLogin(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;

        self::assertEquals(self::identity(), $this->rememberMe->restore($first)?->identity);
    }

    /** forgetAll() runs, from its start to its end, before each call that restore() makes to the storage. */
    #[DataProvider('gracePeriods')]
    #[Test]
    #[Group('fail-closed')]
    public function forgetAllLeavesNoTokenWhateverARestoreIsDoing(int $graceSeconds): void
    {
        $before = 0;
        do {
            $storage = new LaxStorage();
            $policy = new RememberMePolicy(3600, $graceSeconds);
            $rememberMe = new RememberMe($storage, $this->revocations, $policy, $this->clock);
            $token = $rememberMe->issue(self::identity())->value;
            $interrupted = new InterruptedTokenStorageFixture($storage, ++$before, static fn() => $rememberMe->forgetAll('u-1'));

            (new RememberMe($interrupted, $this->revocations, $policy, $this->clock))->restore($token);

            self::assertSame($interrupted->calls >= $before, $storage->tokens === [], "forgetAll() ran before call {$before}");
        } while ($interrupted->calls >= $before);

        self::assertGreaterThan(3, $before);
    }

    /** @return iterable<string, array{int}> */
    public static function gracePeriods(): iterable
    {
        yield 'with a grace period' => [30];
        yield 'without one' => [0];
    }

    #[Test]
    public function gracePeriodEndsAtTheFirstUse(): void
    {
        $storage = new LaxStorage();
        $rememberMe = new RememberMe($storage, $this->revocations, new RememberMePolicy(3600, 30), $this->clock);
        $first = $rememberMe->issue(self::identity())->value;

        $rememberMe->restore($first);
        $this->clock->advance(20);
        $rememberMe->restore($first);

        self::assertEquals(self::at(30), $storage->tokens[hash('sha256', $first)][1]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function replacedTokenComingBackAfterTheGracePeriodRevokesTheFamily(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;
        $next = $this->rememberMe->restore($first)?->token->value ?? '';

        $this->clock->advance(1000);

        self::assertNull($this->rememberMe->restore($first));
        self::assertTrue($this->revocations->isFamilyRevoked(self::family($first)));
        self::assertNull($this->rememberMe->restore($next));
    }

    #[Test]
    #[Group('fail-closed')]
    public function repeatedReplaysCannotStretchTheGracePeriod(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;
        $next = $this->rememberMe->restore($first)?->token->value ?? '';

        $this->clock->advance(20);
        self::assertNotNull($this->rememberMe->restore($first));
        $this->clock->advance(10);

        self::assertNull($this->rememberMe->restore($first));
        self::assertNull($this->rememberMe->restore($next));
    }

    #[Test]
    public function withoutAGracePeriodTheReplacedTokenStopsAtOnce(): void
    {
        $rememberMe = new RememberMe($this->storage, $this->revocations, new RememberMePolicy(3600, 0), $this->clock);
        $first = $rememberMe->issue(self::identity())->value;
        $next = $rememberMe->restore($first)?->token->value ?? '';

        self::assertNull($rememberMe->restore($first));
        self::assertNull($rememberMe->restore($next));
    }

    #[Test]
    public function usedTokenIsRememberedForTheWholeLifetime(): void
    {
        $counters = new RecordingCounterStore($this->clock);
        $rememberMe = new RememberMe(new LaxStorage(), new RevocationStore($counters, $this->clock), new RememberMePolicy(3600, 30), $this->clock);
        $first = $rememberMe->issue(self::identity())->value;

        $rememberMe->restore($first);

        self::assertSame([3600 + JwtValidationPolicy::MAX_CLOCK_SKEW], $counters->ttls);
    }

    #[Test]
    public function unknownTokenOfALiveFamilyLeavesTheFamilyAlone(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;

        self::assertNull($this->rememberMe->restore('krm_' . self::family($first) . '.' . str_repeat('0', 64)));
        self::assertFalse($this->revocations->isFamilyRevoked(self::family($first)));
        self::assertNotNull($this->rememberMe->restore($first));
    }

    #[DataProvider('malformed')]
    #[Test]
    #[Group('fail-closed')]
    public function malformedTokenIsRefusedBeforeAnyLookup(string $token): void
    {
        $storage = new LaxStorage();
        $storage->store(hash('sha256', $token), self::identity(), self::at(3600));

        self::assertNull((new RememberMe($storage, $this->revocations, new RememberMePolicy(3600, 30), $this->clock))->restore($token));
        self::assertArrayHasKey(hash('sha256', $token), $storage->tokens);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformed(): iterable
    {
        $family = str_repeat('a', 32);
        $secret = str_repeat('b', 64);

        yield 'session prefix' => ["kss_{$family}.{$secret}"];
        yield 'no prefix' => ["{$family}.{$secret}"];
        yield 'upper case' => ['krm_' . strtoupper($family) . ".{$secret}"];
        yield 'short family' => ['krm_' . substr($family, 1) . ".{$secret}"];
        yield 'no separator' => ["krm_{$family}{$secret}"];
        yield 'short secret' => ["krm_{$family}." . substr($secret, 1)];
        yield 'trailing newline' => ["krm_{$family}.{$secret}\n"];
        yield 'leading text' => ["x krm_{$family}.{$secret}"];
    }

    #[Test]
    #[Group('fail-closed')]
    public function revokedFamilyRefusesEvenALiveToken(): void
    {
        $first = $this->rememberMe->issue(self::identity())->value;
        $next = $this->rememberMe->restore($first)?->token->value ?? '';

        $this->rememberMe->forget($next);

        self::assertNull($this->storage->find(hash('sha256', $next)));
        self::assertTrue($this->revocations->isFamilyRevoked(self::family($first)));
        self::assertNull($this->rememberMe->restore($first));
    }

    #[Test]
    public function forgettingAMalformedTokenOnlyDeletesIt(): void
    {
        $storage = new LaxStorage();
        $storage->store(hash('sha256', 'krm_bad'), self::identity(), self::at(3600));

        (new RememberMe($storage, $this->revocations, new RememberMePolicy(3600, 30), $this->clock))->forget('krm_bad');

        self::assertSame([], $storage->tokens);
    }

    #[Test]
    public function forgetAllRemovesTheSubjectsTokens(): void
    {
        $mine = $this->rememberMe->issue(self::identity())->value;
        $theirs = $this->rememberMe->issue(new Identity('u-2', AuthenticationScheme::Password))->value;

        $this->rememberMe->forgetAll('u-1');

        self::assertNull($this->rememberMe->restore($mine));
        self::assertNotNull($this->rememberMe->restore($theirs));
    }

    #[Test]
    public function defaultsUseThePolicyDefaultsAndTheSystemClock(): void
    {
        $storage = new LaxStorage();
        $before = time();
        $token = (new RememberMe($storage, new RevocationStore(new InMemoryCounterStore())))->issue(self::identity());

        self::assertGreaterThanOrEqual($before + TokenPolicy::MAX_LIFETIME_SECONDS, $token->expiresAt->getTimestamp());
        self::assertLessThanOrEqual(time() + TokenPolicy::MAX_LIFETIME_SECONDS, $token->expiresAt->getTimestamp());
        self::assertSame([TokenPolicy::MAX_LIFETIME_SECONDS, 30], [(new RememberMePolicy())->lifetimeSeconds, (new RememberMePolicy())->graceSeconds]);
    }

    #[DataProvider('validPolicies')]
    #[Test]
    public function policyAcceptsItsBounds(int $lifetime, int $grace): void
    {
        $policy = new RememberMePolicy($lifetime, $grace);

        self::assertSame([$lifetime, $grace], [$policy->lifetimeSeconds, $policy->graceSeconds]);
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function validPolicies(): iterable
    {
        yield 'shortest' => [60, 0];
        yield 'longest' => [TokenPolicy::MAX_LIFETIME_SECONDS, RememberMePolicy::MAX_GRACE_SECONDS];
    }

    #[DataProvider('invalidPolicies')]
    #[Test]
    public function policyRefusesValuesOutOfBounds(int $lifetime, int $grace, string $setting, int $minimum, int $maximum): void
    {
        try {
            new RememberMePolicy($lifetime, $grace);
            self::fail('expected a refusal');
        } catch (ConfigurationException $refused) {
            self::assertSame(
                [InvalidPolicyException::CODE, "RememberMePolicy: the {$setting} must be between {$minimum} and {$maximum}", 'RememberMePolicy', $setting, $minimum, $maximum],
                [$refused->getCode(), $refused->getMessage(), $refused->subject, $refused->setting, $refused->minimum, $refused->maximum],
            );
        }
    }

    /**
     * @return iterable<string, array{int, int, string, int, int}>
     */
    public static function invalidPolicies(): iterable
    {
        yield 'lifetime too short' => [59, 30, 'lifetime (s)', 60, 2_592_000];
        yield 'lifetime too long' => [2_592_001, 30, 'lifetime (s)', 60, 2_592_000];
        yield 'negative grace' => [3600, -1, 'grace period (s)', 0, 60];
        yield 'grace too long' => [3600, 61, 'grace period (s)', 0, 60];
    }

    private static function family(string $token): string
    {
        return substr($token, 4, 32);
    }

    private static function identity(): Identity
    {
        return new Identity('u-1', AuthenticationScheme::Password, ['admin'], [], ['auth_time' => self::NOW - 86400]);
    }

    private static function at(int $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (self::NOW + $seconds));
    }
}
