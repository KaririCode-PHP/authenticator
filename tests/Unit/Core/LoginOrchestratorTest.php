<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\LoginGuard;
use KaririCode\Authenticator\Core\LoginOrchestrator;
use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
use KaririCode\Authenticator\Core\Mfa\MfaProviders;
use KaririCode\Authenticator\Core\ProviderRegistry;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\SecondFactor;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Session\TrustedDevices;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Event\EventSink;
use KaririCode\Authenticator\Event\LoginFailed;
use KaririCode\Authenticator\Event\LoginSucceeded;
use KaririCode\Authenticator\Event\SecondFactorRequested;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Provider\PasswordProvider;
use KaririCode\Authenticator\Tests\Fixture\CheapHasher;
use KaririCode\Authenticator\Tests\Fixture\FakeMfaProvider;
use KaririCode\Authenticator\Tests\Fixture\FixedLoginProvider;
use KaririCode\Authenticator\Tests\Fixture\InMemoryRateLimiter;
use KaririCode\Authenticator\Tests\Fixture\InMemoryUserProvider;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\LockoutPolicy;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginOrchestratorTest extends TestCase
{
    private const string PASSWORD = 'correct horse battery staple';

    private SteppingClock $clock;

    private InMemoryUserProvider $users;

    private InMemoryRateLimiter $addresses;

    private InMemoryRateLimiter $principals;

    private LoginGuard $guard;

    private AuthenticationContext $context;

    /** @var list<object> */
    private array $events = [];

    private ?LoginOrchestrator $crowded = null;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(1_800_000_000);
        $this->users = new InMemoryUserProvider([
            'ana@example.com' => new UserAccount('u-1', new HashedPassword(password_hash(self::PASSWORD, PASSWORD_BCRYPT, ['cost' => 4])), ['admin']),
        ]);
        $this->addresses = new InMemoryRateLimiter(10);
        $this->principals = new InMemoryRateLimiter(10);
        $this->guard = new LoginGuard($this->addresses, $this->principals, new AccountLockout(new InMemoryCounterStore($this->clock), new LockoutPolicy(threshold: 3), $this->clock));
        $this->context = new AuthenticationContext('203.0.113.7', 'Firefox', 'req-1', 't-1');
    }

    #[Test]
    public function passwordLoginWithoutSecondFactor(): void
    {
        $result = $this->login()->login(new Credentials(" Ana@Example.COM\t", self::PASSWORD), $this->context);

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Password, $result->level);
        self::assertSame('u-1', $result->identity?->subject);
        self::assertSame(['ana@example.com'], $this->users->lookups);
        self::assertCount(1, $this->events);
        self::assertInstanceOf(LoginSucceeded::class, $this->events[0]);
        self::assertSame([$result->identity, AuthenticationLevel::Password, 'password', $this->context], [$this->events[0]->identity, $this->events[0]->level, $this->events[0]->provider, $this->events[0]->context]);
    }

    #[Test]
    public function credentialsReachTheProviderNormalizedAndWhole(): void
    {
        $provider = new FixedLoginProvider('ldap', LoginResult::succeeded(self::identity()));

        $login = $this->login(new ProviderRegistry($provider));
        $login->login(new Credentials(' Ana@Example.com ', 's3cret', 'ldap', ['domain' => 'corp']), $this->context);
        $login->login(new Credentials('ÉLODIE@Example.com', 's3cret', 'ldap'), $this->context);

        self::assertEquals([new Credentials('ana@example.com', 's3cret', 'ldap', ['domain' => 'corp']), new Credentials('élodie@example.com', 's3cret', 'ldap')], $provider->received);
    }

    #[Test]
    #[Group('fail-closed')]
    public function blankPrincipalIsRefusedWithoutCountingAnything(): void
    {
        $result = $this->login()->login(new Credentials("  \t", self::PASSWORD), $this->context);

        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertSame(LoginDeniedException::CODE, $result->failure?->getCode());
        self::assertSame([], $this->users->lookups);
        self::assertSame([[], []], [$this->addresses->used, $this->principals->used]);
        self::assertFailedEvent('', 'password', LoginStatus::Failed);
    }

    #[Test]
    public function wrongPasswordIsChargedAndAudited(): void
    {
        $result = $this->login()->login(new Credentials('ana@example.com', 'wrong'), $this->context);

        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertSame(['auth.login.address.' . hash('sha256', '203.0.113.7') => 1], $this->addresses->used);
        self::assertSame(['auth.login.principal.' . hash('sha256', 'ana@example.com') => 1], $this->principals->used);
        self::assertFailedEvent('ana@example.com', 'password', LoginStatus::Failed);
        self::assertSame($result, $this->failedEvent()->result);
    }

    #[Test]
    #[Group('fail-closed')]
    public function failureThatLocksAnswersWithTheLockAndRefusesTheNextTry(): void
    {
        $login = $this->login();
        $login->login(new Credentials('ana@example.com', 'wrong'), $this->context);
        $login->login(new Credentials('ana@example.com', 'wrong'), $this->context);

        self::assertSame(LoginStatus::AccountLocked, $login->login(new Credentials('ana@example.com', 'wrong'), $this->context)->status);
        self::assertSame(LoginStatus::AccountLocked, $login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context)->status);
        self::assertCount(3, $this->users->lookups, 'a locked account is refused before the lookup');
        self::assertFailedEvent('ana@example.com', 'password', LoginStatus::AccountLocked);
    }

    /** Forty requests at once: each reaches the password check before any of the others has failed. */
    #[Test]
    #[Group('fail-closed')]
    public function attemptsAtOnceAreCheckedOnlyAsOftenAsTheAccountHasFailuresLeft(): void
    {
        $provider = $this->crowd(LoginResult::failed(LoginDeniedException::invalidCredentials()), 39, $answers);
        $login = $this->login(new ProviderRegistry($provider));
        $this->crowded = $login;

        $last = $login->login(new Credentials('ana@example.com', 'wrong'), $this->context);

        self::assertCount(3, $provider->received, 'the threshold of the lockout');
        self::assertSame(LoginStatus::AccountLocked, $last->status);
        self::assertSame(37, count(array_keys($answers, LoginStatus::RateLimited, true)));
        self::assertSame(LoginStatus::AccountLocked, $login->login(new Credentials('ana@example.com', 'wrong'), $this->context)->status);
    }

    #[Test]
    public function rightLoginsAtOnceLockNobodyOut(): void
    {
        $provider = $this->crowd(LoginResult::succeeded(self::identity()), 9, $answers);
        $login = $this->login(new ProviderRegistry($provider));
        $this->crowded = $login;

        self::assertTrue($login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context)->isSuccess());
        self::assertSame([2, 7], [count(array_keys($answers, LoginStatus::Succeeded, true)), count(array_keys($answers, LoginStatus::RateLimited, true))]);
        self::assertTrue($login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context)->isSuccess(), 'and nothing is left of it');
    }

    #[Test]
    #[Group('fail-closed')]
    public function rateLimitRefusesBeforeTheProvider(): void
    {
        $guard = new LoginGuard($this->addresses, new InMemoryRateLimiter(1), new AccountLockout(new InMemoryCounterStore($this->clock), clock: $this->clock));
        $login = $this->login(guard: $guard);
        $login->login(new Credentials('ana@example.com', 'wrong'), $this->context);

        self::assertSame(LoginStatus::RateLimited, $login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context)->status);
        self::assertCount(1, $this->users->lookups);
        self::assertSame(1, $this->addresses->used['auth.login.address.' . hash('sha256', '203.0.113.7')], 'a refusal is not charged');
        self::assertFailedEvent('ana@example.com', 'password', LoginStatus::RateLimited);
    }

    #[Test]
    #[Group('fail-closed')]
    public function unknownProviderKeyIsAConfigurationProblemNotAGuess(): void
    {
        $result = $this->login()->login(new Credentials('ana@example.com', self::PASSWORD, 'radius'), $this->context);

        self::assertSame(LoginStatus::ProviderUnavailable, $result->status);
        self::assertInstanceOf(ConfigurationException::class, $result->failure);
        self::assertSame(ProviderNotRegisteredException::CODE, $result->failure->getCode());
        self::assertSame([[], []], [$this->addresses->used, $this->principals->used]);
        self::assertFailedEvent('ana@example.com', 'radius', LoginStatus::ProviderUnavailable);
    }

    #[Test]
    #[Group('fail-closed')]
    public function throwingProviderIsReportedUnavailableWithItsCause(): void
    {
        $cause = new \PDOException('connection refused');

        $result = $this->login(new ProviderRegistry(new FixedLoginProvider('password', $cause)))->login(new Credentials('ana@example.com', self::PASSWORD), $this->context);

        self::assertSame(LoginStatus::ProviderUnavailable, $result->status);
        self::assertInstanceOf(LoginFailedException::class, $result->failure);
        self::assertSame(LoginProviderFailedException::CODE, $result->failure->getCode());
        self::assertSame($cause, $result->failure->getPrevious());
        self::assertSame([[], []], [$this->addresses->used, $this->principals->used]);
    }

    #[Test]
    public function successResetsThePrincipalBudget(): void
    {
        $login = $this->login();
        $login->login(new Credentials('ana@example.com', 'wrong'), $this->context);
        $login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context);

        self::assertSame([], $this->principals->used);
        self::assertSame(1, $this->addresses->used['auth.login.address.' . hash('sha256', '203.0.113.7')]);
    }

    #[Test]
    public function enrolledSubjectFinishesWithTheSecondFactor(): void
    {
        $login = $this->login(secondFactor: $this->secondFactor());

        $pending = $login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context);
        self::assertSame(LoginStatus::MfaRequired, $pending->status);
        self::assertInstanceOf(SecondFactorRequested::class, $this->events[0]);
        self::assertSame(['u-1', 'password', $this->context], [$this->events[0]->subject, $this->events[0]->provider, $this->events[0]->context]);

        $wrong = $login->completeMfa($pending->challengeToken ?? '', MfaMethod::Totp, '000000', $this->context);
        self::assertSame(LoginStatus::Failed, $wrong->status);
        self::assertFailedEvent('u-1', 'mfa:totp', LoginStatus::Failed);

        $done = $login->completeMfa($pending->challengeToken ?? '', MfaMethod::Totp, '123456', $this->context);
        self::assertSame(LoginStatus::Succeeded, $done->status);
        self::assertSame(AuthenticationLevel::Mfa, $done->level);
        $event = $this->events[2];
        self::assertInstanceOf(LoginSucceeded::class, $event);
        self::assertSame([AuthenticationLevel::Mfa, 'mfa:totp'], [$event->level, $event->provider]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function unknownChallengeIsAuditedWithoutAnAccount(): void
    {
        $result = $this->login(secondFactor: $this->secondFactor())->completeMfa('kmc_unknown', MfaMethod::Totp, '123456', $this->context);

        self::assertSame(LoginContextExpiredException::CODE, $result->failure?->getCode());
        self::assertFailedEvent('', 'mfa:totp', LoginStatus::Failed);
    }

    #[Test]
    #[Group('fail-closed')]
    public function completingWithoutASecondStepIsAConfigurationProblem(): void
    {
        $result = $this->login()->completeMfa('kmc_any', MfaMethod::BackupCode, '1234', $this->context);

        self::assertSame(LoginStatus::ProviderUnavailable, $result->status);
        self::assertSame(ProviderNotRegisteredException::CODE, $result->failure?->getCode());
        self::assertInstanceOf(ConfigurationException::class, $result->failure);
        self::assertSame('mfa:backupcode', $result->failure->provider);
        self::assertFailedEvent('', 'mfa:backupcode', LoginStatus::ProviderUnavailable);
    }

    #[Test]
    public function trustedDeviceSkipsThePromptAtPasswordLevel(): void
    {
        $devices = new TrustedDevices(new InMemoryOpaqueTokenStorage($this->clock), clock: $this->clock);
        $device = $devices->trust(self::identity())->value;

        $result = $this->login(secondFactor: $this->secondFactor($devices))->login(new Credentials('ana@example.com', self::PASSWORD), $this->context, $device);

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Password, $result->level);
    }

    #[Test]
    public function firstFactorCheckedElsewhereGoesThroughTheSameSecondStep(): void
    {
        $login = $this->login(secondFactor: $this->secondFactor());

        $pending = $login->afterFirstFactor(LoginResult::succeeded(self::identity()), 'social:google', $this->context);
        self::assertSame(LoginStatus::MfaRequired, $pending->status);
        self::assertInstanceOf(SecondFactorRequested::class, $this->events[0]);
        self::assertSame(['u-1', 'social:google'], [$this->events[0]->subject, $this->events[0]->provider]);

        $refused = LoginResult::failed(LoginContextExpiredException::mustRestart());
        self::assertSame($refused, $login->afterFirstFactor($refused, 'social:google', $this->context));
        self::assertFailedEvent('', 'social:google', LoginStatus::Failed);
    }

    #[Test]
    public function withoutASinkNothingIsEmitted(): void
    {
        $login = new LoginOrchestrator(new ProviderRegistry(new PasswordProvider($this->users, new CheapHasher())), $this->guard);

        self::assertTrue($login->login(new Credentials('ana@example.com', self::PASSWORD), $this->context)->isSuccess());
        self::assertSame(LoginStatus::Failed, $login->login(new Credentials('ana@example.com', 'wrong'), $this->context)->status);
        self::assertSame([], $this->events);
    }

    /**
     * A provider that starts the next of $others logins while it checks one; $answers holds how they ended.
     *
     * @param list<LoginStatus>|null $answers
     */
    private function crowd(LoginResult $answer, int $others, ?array &$answers): FixedLoginProvider
    {
        $answers = [];

        return new FixedLoginProvider('password', $answer, function () use (&$others, &$answers): void {
            while ($others-- > 0) {
                $answers[] = $this->crowded?->login(new Credentials('ana@example.com', 'any'), $this->context)->status;
            }
        });
    }

    private function login(?ProviderRegistry $providers = null, ?SecondFactor $secondFactor = null, ?LoginGuard $guard = null): LoginOrchestrator
    {
        return new LoginOrchestrator(
            $providers ?? new ProviderRegistry(new PasswordProvider($this->users, new CheapHasher(), $this->clock)),
            $guard ?? $this->guard,
            $secondFactor,
            new EventSink(function (object $event): void {
                $this->events[] = $event;
            }),
        );
    }

    private function secondFactor(?TrustedDevices $devices = null): SecondFactor
    {
        return new SecondFactor(
            new MfaProviders(new FakeMfaProvider(MfaMethod::Totp, ['u-1'])),
            new MfaChallenges(new InMemoryOpaqueTokenStorage($this->clock), clock: $this->clock),
            new AccountLockout(new InMemoryCounterStore($this->clock), clock: $this->clock),
            $devices,
        );
    }

    private function failedEvent(): LoginFailed
    {
        $event = end($this->events);
        self::assertInstanceOf(LoginFailed::class, $event);

        return $event;
    }

    private function assertFailedEvent(string $account, string $provider, LoginStatus $status): void
    {
        $event = $this->failedEvent();
        self::assertSame([$account, $provider, $status, $this->context], [$event->account, $event->provider, $event->result->status, $event->context]);
    }

    private static function identity(): Identity
    {
        return new Identity('u-1', AuthenticationScheme::Password, ['admin'], [], ['auth_time' => 1_800_000_000]);
    }
}
