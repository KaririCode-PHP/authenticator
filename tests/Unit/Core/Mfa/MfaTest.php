<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Mfa;

use KaririCode\Authenticator\Core\Mfa\BackupCodeMfaProvider;
use KaririCode\Authenticator\Core\Mfa\Base32;
use KaririCode\Authenticator\Core\Mfa\Totp;
use KaririCode\Authenticator\Core\Mfa\TotpEnroller;
use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Tests\Fixture\CheapHasher;
use KaririCode\Authenticator\Tests\Fixture\InMemoryMfaStore;
use KaririCode\Authenticator\Tests\Fixture\RecordingCounterStore;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\BackupCodeSet;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class MfaTest extends TestCase
{
    private const int NOW = 1_800_000_015;

    private SteppingClock $clock;

    private InMemoryMfaStore $store;

    private TotpVerifier $verifier;

    protected function setUp(): void
    {
        $this->clock = new SteppingClock(self::NOW);
        $this->store = new InMemoryMfaStore();
        $this->verifier = new TotpVerifier(new InMemoryCounterStore($this->clock), $this->clock);
    }

    // ── TotpVerifier ─────────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function codePassesOnceWithinTheWindow(): void
    {
        $code = self::code(0);

        self::assertTrue($this->verifier->verify('u-42', self::rfcKey(), $code));
        self::assertFalse($this->verifier->verify('u-42', self::rfcKey(), $code), 'a code passes once (RFC 6238 §5.2)');
        self::assertTrue($this->verifier->verify('u-7', self::rfcKey(), $code), 'the claim is per subject');
        self::assertTrue($this->verifier->verify('u-42', self::rfcKey(), self::code(1)), 'the next step has its own code');
        self::assertTrue($this->verifier->verify('u-42', self::rfcKey(), self::code(-1)));
        self::assertFalse($this->verifier->verify('u-42', self::rfcKey(), self::code(2)));
        self::assertFalse($this->verifier->verify('u-42', self::rfcKey(), self::code(-2)));
    }

    #[Test]
    public function driftCanBeTurnedOff(): void
    {
        $strict = new TotpVerifier(new InMemoryCounterStore($this->clock), $this->clock, driftSteps: 0);

        self::assertFalse($strict->verify('u-42', self::rfcKey(), self::code(-1)));
        self::assertFalse($strict->verify('u-42', self::rfcKey(), self::code(1)));
        self::assertTrue($strict->verify('u-42', self::rfcKey(), self::code(0)));
    }

    #[Test]
    public function driftIsZeroOrOneStep(): void
    {
        foreach ([-1, 2] as $drift) {
            try {
                new TotpVerifier(new InMemoryCounterStore($this->clock), $this->clock, $drift);
                self::fail("a drift of {$drift} steps must be refused");
            } catch (ConfigurationException $refused) {
                self::assertSame(InvalidPolicyException::CODE, $refused->getCode());
                self::assertSame(['TotpVerifier: the drift (steps) must be between 0 and 1', 'TotpVerifier', 'drift (steps)', 0, 1], [$refused->getMessage(), $refused->subject, $refused->setting, $refused->minimum, $refused->maximum]);
            }
        }
    }

    #[Test]
    public function claimOutlivesTheWindow(): void
    {
        $code = self::code(1);
        self::assertTrue($this->verifier->verify('u-42', self::rfcKey(), $code));

        $this->clock->advance(60); // the code's step is now the previous one, still inside the window
        self::assertFalse($this->verifier->verify('u-42', self::rfcKey(), $code));
    }

    #[Test]
    #[Group('fail-closed')]
    public function malformedCodesAndWeakSecretsFail(): void
    {
        foreach (['12345', '1234567', 'abcdef', ' ' . self::code(0), self::code(0) . "\n", ''] as $code) {
            self::assertFalse($this->verifier->verify('u-42', self::rfcKey(), $code), var_export($code, true));
        }

        self::assertFalse($this->verifier->verify('u-42', Base32::encode(str_repeat('k', 15)), Totp::at(str_repeat('k', 15), self::NOW)), 'secrets need 128 bits');
        self::assertTrue($this->verifier->verify('u-42', Base32::encode(str_repeat('k', 16)), Totp::at(str_repeat('k', 16), self::NOW)));
        self::assertFalse($this->verifier->verify('u-42', 'NOT BASE32!', '123456'));
        self::assertTrue(TotpVerifier::isUsableSecret(self::rfcKey()));
        self::assertTrue(TotpVerifier::isUsableSecret(Base32::encode(str_repeat('k', 16))));
        self::assertFalse(TotpVerifier::isUsableSecret(Base32::encode(str_repeat('k', 15))));
        self::assertFalse(TotpVerifier::isUsableSecret('1'));
    }

    #[Test]
    public function usedStepsAreKeptUnderAHashOfTheSubject(): void
    {
        $counters = new RecordingCounterStore($this->clock);
        (new TotpVerifier($counters, $this->clock))->verify('ana@example.com', self::rfcKey(), self::code(0));

        self::assertSame(['auth.totp.used.' . hash('sha256', 'ana@example.com') . '.' . intdiv(self::NOW, 30)], $counters->keys);
        self::assertSame([120], $counters->ttls, 'the claim outlives the 90-second window');
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $verifier = new TotpVerifier(new InMemoryCounterStore());

        self::assertTrue($verifier->verify('u-42', self::rfcKey(), Totp::at('12345678901234567890', time())));
    }

    // ── TotpMfaProvider ──────────────────────────────────────────────────

    #[Test]
    public function totpProviderReadsTheEnrolledSecret(): void
    {
        $provider = new TotpMfaProvider($this->store, $this->verifier);

        self::assertSame(MfaMethod::Totp, $provider->method());
        self::assertFalse($provider->isEnrolled('u-42'));
        self::assertFalse($provider->verify('u-42', self::code(0)));

        $this->store->secrets['u-42'] = self::rfcKey();
        $provider->challenge('u-42');
        self::assertTrue($provider->isEnrolled('u-42'));
        self::assertTrue($provider->verify('u-42', self::code(0)));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aSecretOnFileThatCannotBeUsedIsStillAnEnrolmentAndAcceptsNoCode(): void
    {
        $provider = new TotpMfaProvider($this->store, $this->verifier);
        $short = str_repeat('k', 10);
        $unusable = ['80 bits' => Base32::encode($short), 'grouped' => chunk_split(self::rfcKey(), 4, ' '), 'corrupt' => 'corrupt!', 'empty' => ''];

        foreach ($unusable as $kind => $secret) {
            $this->store->secrets['u-7'] = $secret;

            self::assertTrue($provider->isEnrolled('u-7'), $kind . ': the second factor stays due');
            self::assertFalse($provider->verify('u-7', self::code(0)), $kind);
            self::assertFalse($provider->verify('u-7', Totp::at($short, self::NOW)), $kind);
        }
    }

    // ── BackupCodeMfaProvider and BackupCodeSet ──────────────────────────

    #[Test]
    public function backupCodePassesOnceWhateverItsFormatting(): void
    {
        $hasher = new CheapHasher();
        $codes = BackupCodeSet::generate($hasher, 3);
        $this->store->codes['u-42'] = $codes->hashes;
        $provider = new BackupCodeMfaProvider($this->store, $hasher);
        [$first, $second, $third] = $codes->revealPlain();

        self::assertSame(MfaMethod::BackupCode, $provider->method());
        self::assertTrue($provider->isEnrolled('u-42'));
        $provider->challenge('u-42');
        self::assertTrue($provider->verify('u-42', $first));
        self::assertFalse($provider->verify('u-42', $first), 'a code passes once');
        self::assertTrue($provider->verify('u-42', strtoupper(str_replace('-', ' ', $second))));
        self::assertTrue($provider->verify('u-42', str_replace('-', '', $third)));
        self::assertFalse($provider->isEnrolled('u-42'), 'no codes left');
    }

    #[Test]
    #[Group('fail-closed')]
    public function backupCodeFailsWhenWrongMalformedOrLostInARace(): void
    {
        $hasher = new CheapHasher();
        $codes = BackupCodeSet::generate($hasher, 1);
        $this->store->codes['u-42'] = $codes->hashes;
        $provider = new BackupCodeMfaProvider($this->store, $hasher);

        self::assertFalse($provider->verify('u-42', 'not-a-code'));
        self::assertSame(0, $hasher->verified, 'a malformed code reaches no hash');
        self::assertFalse($provider->verify('u-42', '0000-0000-0000-0000'));
        self::assertFalse($provider->verify('u-42', $codes->revealPlain()[0] . '0'), 'seventeen digits');
        self::assertFalse($provider->verify('u-7', $codes->revealPlain()[0]), 'codes belong to their subject');

        $this->store->loseConsumeRace = true;
        self::assertFalse($provider->verify('u-42', $codes->revealPlain()[0]));
    }

    #[Test]
    public function codeSetHoldsSixtyFourBitCodesAndHidesThem(): void
    {
        $hasher = new CheapHasher();
        $codes = BackupCodeSet::generate($hasher);

        self::assertCount(10, $codes->revealPlain());
        self::assertCount(10, $codes->hashes);
        self::assertSame(10, $hasher->hashed);
        self::assertCount(10, array_unique($codes->revealPlain()));
        foreach ($codes->revealPlain() as $index => $code) {
            self::assertMatchesRegularExpression('/\A[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\z/', $code);
            self::assertTrue(password_verify(str_replace('-', '', $code), $codes->hashes[$index]));
        }
        self::assertSame(['count' => 10, 'plain' => '[REDACTED]', 'hashes' => '[REDACTED]'], $codes->__debugInfo());
    }

    #[Test]
    public function codeSetSizeIsBounded(): void
    {
        self::assertCount(20, BackupCodeSet::generate(new CheapHasher(), 20)->hashes);
        self::assertCount(1, BackupCodeSet::generate(new CheapHasher(), 1)->hashes);

        foreach ([0, 21] as $count) {
            try {
                BackupCodeSet::generate(new CheapHasher(), $count);
                self::fail('expected a refusal');
            } catch (ConfigurationException $refused) {
                self::assertSame(['BackupCodeSet: the count must be between 1 and 20', 'count', 1, 20], [$refused->getMessage(), $refused->setting, $refused->minimum, $refused->maximum]);
            }
        }
    }

    // ── TotpEnroller ─────────────────────────────────────────────────────

    #[Test]
    public function enrolmentIsSavedOnlyAfterAValidCode(): void
    {
        $enroller = new TotpEnroller($this->store, $this->store, new CheapHasher(), $this->verifier);
        $pending = $enroller->begin('ana@example.com', 'Acme');
        $key = Base32::decode($pending->secret) ?? '';

        self::assertSame(20, strlen($key), '160-bit secret');
        self::assertSame(Totp::provisioningUri($pending->secret, 'ana@example.com', 'Acme'), $pending->provisioningUri);
        self::assertCount(10, $pending->backupCodes->hashes);
        self::assertSame(['secret' => '[REDACTED]', 'provisioningUri' => '[REDACTED]', 'backupCodes' => '[REDACTED]'], $pending->__debugInfo());
        self::assertSame([], $this->store->secrets, 'begin() stores nothing');

        self::assertFalse($enroller->confirm('u-42', $pending, '000000'));
        self::assertSame([], $this->store->secrets);

        $code = Totp::at($key, self::NOW);
        self::assertTrue($enroller->confirm('u-42', $pending, $code));
        self::assertSame($pending->secret, $this->store->secrets['u-42']);
        self::assertSame($pending->backupCodes->hashes, $this->store->codes['u-42']);
        self::assertFalse((new TotpMfaProvider($this->store, $this->verifier))->verify('u-42', $code), 'the confirming code cannot be replayed at login');
    }

    #[Test]
    public function codesCanBeRegeneratedAndTheFactorDisabled(): void
    {
        $enroller = new TotpEnroller($this->store, $this->store, new CheapHasher(), $this->verifier);
        $this->store->secrets['u-42'] = self::rfcKey();
        $this->store->codes['u-42'] = ['old'];

        $fresh = $enroller->regenerateBackupCodes('u-42');
        self::assertSame($fresh->hashes, $this->store->codes['u-42']);

        $enroller->disable('u-42');
        self::assertArrayNotHasKey('u-42', $this->store->secrets);
        self::assertSame([], $this->store->codes['u-42']);
    }

    private static function code(int $offset): string
    {
        return Totp::hotp('12345678901234567890', intdiv(self::NOW, 30) + $offset);
    }

    /** The RFC 6238 SHA-1 test key "12345678901234567890" in Base32, made when the test runs (Specification §23.5). */
    private static function rfcKey(): string
    {
        return str_repeat('GEZDGNBVGY3TQOJQ', 2);
    }
}
