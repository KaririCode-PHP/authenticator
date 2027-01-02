<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core;

use KaririCode\Authenticator\Contract\AccountLockoutPolicy;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Mfa\Base32;
use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
use KaririCode\Authenticator\Core\Mfa\MfaProviders;
use KaririCode\Authenticator\Core\Mfa\Totp;
use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\SecondFactor;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Session\TrustedDevices;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\InvalidMfaCodeException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\MfaFailedException;
use KaririCode\Authenticator\Exception\MfaNotEnrolledException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
use KaririCode\Authenticator\Tests\Fixture\FakeMfaProvider;
use KaririCode\Authenticator\Tests\Fixture\InMemoryMfaStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\LockoutPolicy;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SecondFactorTest extends TestCase
{
    private SteppingClock $clock;

    private FakeMfaProvider $totp;

    private MfaChallenges $challenges;

    private AccountLockout $failures;

    private TrustedDevices $devices;

    private SecondFactor $secondFactor;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(1_800_000_000);
        $this->totp = new FakeMfaProvider(MfaMethod::Totp, ['u-1']);
        $this->challenges = new MfaChallenges(new InMemoryOpaqueTokenStorage($this->clock), clock: $this->clock);
        $this->failures = new AccountLockout(new InMemoryCounterStore($this->clock), new LockoutPolicy(threshold: 3), $this->clock);
        $this->devices = new TrustedDevices(new InMemoryOpaqueTokenStorage($this->clock), clock: $this->clock);
        $this->secondFactor = new SecondFactor(new MfaProviders($this->totp, new FakeMfaProvider(MfaMethod::Sms)), $this->challenges, $this->failures, $this->devices);
    }

    #[Test]
    public function subjectWithoutASecondFactorPassesAtPasswordLevel(): void
    {
        $result = $this->secondFactor->begin(self::identity('u-2'));

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Password, $result->level);
        self::assertEquals(self::identity('u-2'), $result->identity);
    }

    #[Test]
    public function enrolledSubjectGetsAChallenge(): void
    {
        $result = $this->secondFactor->begin(self::identity('u-1'));

        self::assertSame(LoginStatus::MfaRequired, $result->status);
        self::assertNull($result->identity);
        self::assertSame('u-1', $this->secondFactor->subject($result->challengeToken ?? ''));
        self::assertSame([MfaMethod::Totp], $this->secondFactor->methods($result->challengeToken ?? ''));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aTotpSecretThatCannotBeUsedNeverLetsThePasswordFinishTheLogin(): void
    {
        $store = new InMemoryMfaStore();
        $store->secrets['u-1'] = 'JBSWY3DPEHPK3PXP';   // 80 bits, as other systems issue them
        $verifier = new TotpVerifier(new InMemoryCounterStore($this->clock), $this->clock);
        $secondFactor = new SecondFactor(new MfaProviders(new TotpMfaProvider($store, $verifier)), $this->challenges, $this->failures);

        $pending = $secondFactor->begin(self::identity('u-1'));
        $code = Totp::at(Base32::decode('JBSWY3DPEHPK3PXP') ?? '', $this->clock->now()->getTimestamp());
        $answered = $secondFactor->complete($pending->challengeToken ?? '', MfaMethod::Totp, $code);

        self::assertSame(LoginStatus::MfaRequired, $pending->status);
        self::assertSame(LoginStatus::Failed, $answered->status);
        self::assertInstanceOf(InvalidMfaCodeException::class, $answered->failure);
        self::assertSame(LoginStatus::Succeeded, $secondFactor->begin(self::identity('u-2'))->status, 'no secret on file');
    }

    #[Test]
    public function trustedDeviceSkipsThePromptButNotTheLevel(): void
    {
        $device = $this->devices->trust(self::identity('u-1'))->value;
        $theirs = $this->devices->trust(self::identity('u-9'))->value;

        $trusted = $this->secondFactor->begin(self::identity('u-1'), $device);

        self::assertSame(LoginStatus::Succeeded, $trusted->status);
        self::assertSame(AuthenticationLevel::Password, $trusted->level);
        self::assertSame(LoginStatus::MfaRequired, $this->secondFactor->begin(self::identity('u-1'), $theirs)->status);
        self::assertSame(LoginStatus::MfaRequired, $this->secondFactor->begin(self::identity('u-1'))->status);
        $withoutDevices = new SecondFactor(new MfaProviders($this->totp), $this->challenges, $this->failures);
        self::assertSame(LoginStatus::MfaRequired, $withoutDevices->begin(self::identity('u-1'), $device)->status);
    }

    #[Test]
    public function rightCodeFinishesTheLoginAtMfaLevelOnce(): void
    {
        $token = $this->challenge();

        $result = $this->secondFactor->complete($token, MfaMethod::Totp, '123456');

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Mfa, $result->level);
        self::assertEquals(self::identity('u-1'), $result->identity);
        self::assertSame([['u-1', '123456']], $this->totp->verified);
        self::assertContextExpired($this->secondFactor->complete($token, MfaMethod::Totp, '123456'));
        self::assertNull($this->secondFactor->subject($token));
    }

    #[Test]
    #[Group('fail-closed')]
    public function unknownChallengeIsRefused(): void
    {
        self::assertContextExpired($this->secondFactor->complete('kmc_' . str_repeat('0', 64), MfaMethod::Totp, '123456'));
        self::assertSame([], $this->secondFactor->methods('kmc_unknown'));
        self::assertNull($this->secondFactor->subject('kmc_unknown'));
        self::assertSame([], $this->totp->verified);
    }

    #[Test]
    #[Group('fail-closed')]
    public function methodMustBeOfferedAndEnrolled(): void
    {
        $token = $this->challenge();

        self::assertNotEnrolled($this->secondFactor->complete($token, MfaMethod::Email, '123456'));
        self::assertNotEnrolled($this->secondFactor->complete($token, MfaMethod::Sms, '123456'));
        self::assertNotNull($this->secondFactor->subject($token), 'the challenge stays open');
    }

    #[Test]
    #[Group('fail-closed')]
    public function wrongCodesLockTheSecondFactor(): void
    {
        $token = $this->challenge();

        self::assertWrongCode($this->secondFactor->complete($token, MfaMethod::Totp, '000000'));
        self::assertWrongCode($this->secondFactor->complete($token, MfaMethod::Totp, '000000'));
        $locked = $this->secondFactor->complete($token, MfaMethod::Totp, '000000');

        self::assertLocked($locked);
        self::assertLocked($this->secondFactor->complete($token, MfaMethod::Totp, '123456'));
        self::assertLocked($this->secondFactor->begin(self::identity('u-1')));
        self::assertNotNull($this->failures->lockedUntil('mfa:u-1'));
        self::assertNull($this->failures->lockedUntil('u-1'), 'apart from the password lockout');
    }

    /** Forty answers at once: each reaches the check of the code before any of the others has failed. */
    #[Test]
    #[Group('fail-closed')]
    public function codesAnsweredAtOnceAreCheckedOnlyAsOftenAsTheSubjectHasFailuresLeft(): void
    {
        [$others, $answers, $answer] = [39, [], null];
        $totp = new FakeMfaProvider(MfaMethod::Totp, ['u-1'], onVerify: static function () use (&$others, &$answers, &$answer): void {
            while ($others-- > 0) {
                $answers[] = $answer?->__invoke()->status;
            }
        });
        $secondFactor = new SecondFactor(new MfaProviders($totp), $this->challenges, $this->failures);
        $token = $secondFactor->begin(self::identity('u-1'))->challengeToken ?? '';
        $answer = static fn(): LoginResult => $secondFactor->complete($token, MfaMethod::Totp, '000000');

        self::assertLocked($answer());
        self::assertCount(3, $totp->verified, 'the threshold of the failure policy');
        self::assertSame(37, count(array_keys($answers, LoginStatus::RateLimited, true)));
    }

    /** A policy of your own that does not reserve is asked before the check and told after it, as ever. */
    #[Test]
    public function aPolicyWithoutReservationsIsAskedBeforeAndToldAfter(): void
    {
        $policy = $this->createMock(AccountLockoutPolicy::class);
        $policy->expects(self::exactly(2))->method('lockedUntil')->with('mfa:u-1')->willReturn(null);
        $policy->expects(self::once())->method('recordFailure')->with('mfa:u-1')->willReturn(null);
        $secondFactor = new SecondFactor(new MfaProviders($this->totp), $this->challenges, $policy);
        $token = $secondFactor->begin(self::identity('u-1'))->challengeToken ?? '';

        self::assertWrongCode($secondFactor->complete($token, MfaMethod::Totp, '000000'));
    }

    #[Test]
    public function rightCodeClearsEarlierWrongOnes(): void
    {
        $first = $this->challenge();
        $this->secondFactor->complete($first, MfaMethod::Totp, '000000');
        $this->secondFactor->complete($first, MfaMethod::Totp, '000000');
        $this->secondFactor->complete($first, MfaMethod::Totp, '123456');

        $second = $this->challenge();
        self::assertWrongCode($this->secondFactor->complete($second, MfaMethod::Totp, '000000'));
        self::assertWrongCode($this->secondFactor->complete($second, MfaMethod::Totp, '000000'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function challengeFinishedConcurrentlyIsRefused(): void
    {
        $token = '';
        $racing = new FakeMfaProvider(MfaMethod::Totp, ['u-1'], onVerify: function () use (&$token): void {
            $this->challenges->redeem($token);
        });
        $secondFactor = new SecondFactor(new MfaProviders($racing), $this->challenges, $this->failures);
        $token = $secondFactor->begin(self::identity('u-1'))->challengeToken ?? '';

        self::assertContextExpired($secondFactor->complete($token, MfaMethod::Totp, '123456'));
    }

    #[Test]
    public function challengeAsksAnEnrolledMethodToDeliverACode(): void
    {
        $token = $this->challenge();

        self::assertTrue($this->secondFactor->challenge($token, MfaMethod::Totp));
        self::assertSame(['u-1'], $this->totp->challenged);
        self::assertFalse($this->secondFactor->challenge($token, MfaMethod::Sms));
        self::assertFalse($this->secondFactor->challenge($token, MfaMethod::Email));
        self::assertFalse($this->secondFactor->challenge('kmc_unknown', MfaMethod::Totp));
        self::assertSame(['u-1'], $this->totp->challenged);
    }

    private function challenge(): string
    {
        $token = $this->secondFactor->begin(self::identity('u-1'))->challengeToken;
        self::assertNotNull($token);

        return $token;
    }

    private static function identity(string $subject): Identity
    {
        return new Identity($subject, AuthenticationScheme::Password, ['admin'], [], ['auth_time' => 1_800_000_000]);
    }

    private static function assertContextExpired(LoginResult $result): void
    {
        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertInstanceOf(LoginFailedException::class, $result->failure);
        self::assertSame(LoginContextExpiredException::CODE, $result->failure->getCode());
    }

    private static function assertNotEnrolled(LoginResult $result): void
    {
        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertSame(MfaNotEnrolledException::CODE, $result->failure?->getCode());
    }

    private static function assertWrongCode(LoginResult $result): void
    {
        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertInstanceOf(MfaFailedException::class, $result->failure);
        self::assertSame(InvalidMfaCodeException::CODE, $result->failure->getCode());
    }

    private static function assertLocked(LoginResult $result): void
    {
        self::assertSame(LoginStatus::AccountLocked, $result->status);
        self::assertInstanceOf(AccountLockedException::class, $result->failure);
        self::assertNotNull($result->failure->lockedUntil);
    }
}
