<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Core\Security\Argon2idHasher;
use KaririCode\Authenticator\Core\Security\BcryptHasher;
use KaririCode\Authenticator\Enum\HashAlgorithm;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class HasherTest extends TestCase
{
    // ── Argon2idHasher ───────────────────────────────────────────────────

    #[Test]
    public function argon2idHashesAndVerifies(): void
    {
        $hasher = new Argon2idHasher(memoryCost: 15360, timeCost: 2, threads: 1);
        $hash = $hasher->hash('correct horse battery staple');

        self::assertSame(HashAlgorithm::Argon2id, $hash->algorithm());
        self::assertStringContainsString('m=15360,t=2,p=1', $hash->hash);
        self::assertTrue($hasher->verify('correct horse battery staple', $hash));
        self::assertFalse($hasher->verify('correct horse battery stapler', $hash));
        self::assertFalse($hasher->needsRehash($hash));
        self::assertTrue((new Argon2idHasher(memoryCost: 16384, timeCost: 2, threads: 1))->needsRehash($hash));
    }

    #[Test]
    public function argon2idDefaultsAreOwaspsFirstOption(): void
    {
        $hash = new HashedPassword(password_hash('secret', PASSWORD_ARGON2ID, ['memory_cost' => 19456, 'time_cost' => 2, 'threads' => 1]));

        self::assertFalse((new Argon2idHasher())->needsRehash($hash));
    }

    /**
     * @return iterable<string, array{int, int, int, string}>
     */
    public static function argon2idOutOfBounds(): iterable
    {
        yield 'memory too low' => [15359, 2, 1, 'the memory cost (KiB) must be between 15360 and 524288'];
        yield 'memory too high' => [524289, 2, 1, 'the memory cost (KiB) must be between 15360 and 524288'];
        yield 'time too low' => [15360, 1, 1, 'the time cost must be between 2 and 20'];
        yield 'time too high' => [15360, 21, 1, 'the time cost must be between 2 and 20'];
        yield 'threads too low' => [15360, 2, 0, 'the threads must be between 1 and 64'];
        yield 'threads too high' => [15360, 2, 65, 'the threads must be between 1 and 64'];
    }

    #[DataProvider('argon2idOutOfBounds')]
    #[Test]
    public function argon2idRefusesParametersOutOfBounds(int $memory, int $time, int $threads, string $problem): void
    {
        $this->expectException(InvalidPolicyException::class);
        $this->expectExceptionCode(InvalidPolicyException::CODE);
        $this->expectExceptionMessage('Argon2idHasher: ' . $problem);

        new Argon2idHasher($memory, $time, $threads);
    }

    #[Test]
    public function argon2idAcceptsTheBoundsThemselves(): void
    {
        $hash = new HashedPassword(password_hash('secret', PASSWORD_ARGON2ID, ['memory_cost' => 524288, 'time_cost' => 20, 'threads' => 64]));

        self::assertFalse((new Argon2idHasher(524288, 20, 64))->needsRehash($hash));
        self::assertTrue((new Argon2idHasher(15360, 2, 1))->needsRehash($hash));
    }

    // ── BcryptHasher ─────────────────────────────────────────────────────

    #[Test]
    public function bcryptHashesAndVerifiesWithoutPrehash(): void
    {
        $hasher = new BcryptHasher(cost: 10);
        $hash = $hasher->hash('correct horse battery staple');

        self::assertSame(HashAlgorithm::Bcrypt, $hash->algorithm());
        self::assertStringStartsWith('$2y$10$', $hash->hash);
        self::assertTrue(password_verify('correct horse battery staple', $hash->hash), 'a plain password_verify() reads it');
        self::assertTrue($hasher->verify('correct horse battery staple', $hash));
        self::assertFalse($hasher->verify('wrong', $hash));
        self::assertFalse($hasher->needsRehash($hash));
        self::assertTrue((new BcryptHasher(cost: 11))->needsRehash($hash));
    }

    #[Test]
    public function bcryptDefaultCostIsTwelve(): void
    {
        $hash = new HashedPassword(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 12]));

        self::assertFalse((new BcryptHasher())->needsRehash($hash));
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function bcryptCosts(): iterable
    {
        yield 'below' => [9, false];
        yield 'lowest' => [10, true];
        yield 'highest' => [16, true];
        yield 'above' => [17, false];
    }

    #[DataProvider('bcryptCosts')]
    #[Test]
    public function bcryptCostIsBounded(int $cost, bool $accepted): void
    {
        if (!$accepted) {
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionMessage('BcryptHasher: the cost must be between 10 and 16');
        }

        $hasher = new BcryptHasher($cost);

        self::assertTrue($hasher->needsRehash(new HashedPassword(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4]))));
    }

    // ── Decoys ───────────────────────────────────────────────────────────

    /** A decoy that password_verify() cannot read would fail at once, and the time would tell. */
    #[Test]
    public function argon2idDecoyHasTheShapeOfAHashAndMatchesNothing(): void
    {
        $hasher = new Argon2idHasher(memoryCost: 15360, timeCost: 3, threads: 1);
        $decoy = $hasher->decoy();

        foreach ([$hasher->hash('passphrase'), $decoy] as $hash) {
            self::assertMatchesRegularExpression('~\A\$argon2id\$v=19\$m=15360,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}\z~', $hash->hash);
            [, , , , $salt, $tag] = explode('$', $hash->hash);
            self::assertSame([16, 32], [strlen((string) base64_decode($salt, true)), strlen((string) base64_decode($tag, true))]);
        }

        self::assertFalse($hasher->needsRehash($decoy));
        self::assertFalse($hasher->verify('passphrase', $decoy));
        self::assertNotSame($decoy->hash, $hasher->decoy()->hash);
    }

    #[Test]
    public function bcryptDecoyIsComputedInFullAndMatchesNothing(): void
    {
        $hasher = new BcryptHasher(cost: 10);
        $decoy = $hasher->decoy();

        foreach ([$hasher->hash('passphrase'), $decoy] as $hash) {
            self::assertMatchesRegularExpression('~\A\$2y\$10\$[./A-Za-z0-9]{53}\z~', $hash->hash);
            self::assertStringStartsWith(substr($hash->hash, 0, 28), crypt('passphrase', $hash->hash), 'bcrypt reads the cost and the salt');
        }

        self::assertFalse($hasher->needsRehash($decoy));
        self::assertFalse($hasher->verify('passphrase', $decoy));
        self::assertNotSame($decoy->hash, $hasher->decoy()->hash);
    }

    // ── Moving between hashers ───────────────────────────────────────────

    #[Test]
    public function eachHasherVerifiesTheOthersHashesAndAsksForARehash(): void
    {
        $argon2id = new Argon2idHasher(memoryCost: 15360, timeCost: 2, threads: 1);
        $bcrypt = new BcryptHasher(cost: 10);
        $fromBcrypt = $bcrypt->hash('passphrase');
        $fromArgon2id = $argon2id->hash('passphrase');

        self::assertTrue($argon2id->verify('passphrase', $fromBcrypt));
        self::assertTrue($argon2id->needsRehash($fromBcrypt));
        self::assertTrue($bcrypt->verify('passphrase', $fromArgon2id));
        self::assertTrue($bcrypt->needsRehash($fromArgon2id));
    }
}
