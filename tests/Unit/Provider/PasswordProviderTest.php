<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Provider;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Provider\PasswordProvider;
use KaririCode\Authenticator\Tests\Fixture\CheapHasher;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\InMemoryUserProvider;
use KaririCode\Authenticator\ValueObject\Credentials;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PasswordProviderTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    private const string PASSWORD = 'correct horse battery staple';

    private InMemoryUserProvider $users;

    private CheapHasher $hasher;

    private PasswordProvider $provider;

    protected function setUp(): void
    {
        $this->hasher = new CheapHasher();
        $this->users = new InMemoryUserProvider([
            'ana@example.com' => new UserAccount('u-1', new HashedPassword(password_hash(self::PASSWORD, PASSWORD_BCRYPT, ['cost' => 4])), ['admin'], ['tid' => 't-1']),
            'bob@example.com' => new UserAccount('u-2'),
        ]);
        $this->provider = new PasswordProvider($this->users, $this->hasher, new FrozenClock(self::NOW));
    }

    #[Test]
    public function servesThePasswordKey(): void
    {
        self::assertSame('password', $this->provider->key());
        self::assertSame(PasswordProvider::KEY, $this->provider->key());
    }

    #[Test]
    public function rightPasswordLogsTheAccountIn(): void
    {
        $result = $this->provider->login(new Credentials('ana@example.com', self::PASSWORD));

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Password, $result->level);
        self::assertNotNull($result->identity);
        self::assertSame('u-1', $result->identity->subject);
        self::assertSame(AuthenticationScheme::Password, $result->identity->scheme);
        self::assertSame(['admin'], $result->identity->roles);
        self::assertSame(['tid' => 't-1', 'auth_time' => self::NOW], $result->identity->claims);
        self::assertSame(1, $this->hasher->verified);
        self::assertSame(0, $this->hasher->hashed);
        self::assertSame([], $this->users->updatedHashes);
    }

    #[Test]
    #[Group('fail-closed')]
    public function wrongPasswordIsRefused(): void
    {
        self::assertInvalidCredentials($this->provider->login(new Credentials('ana@example.com', 'wrong password')));
        self::assertSame(1, $this->hasher->verified);
    }

    #[Test]
    #[Group('fail-closed')]
    public function unknownAccountCostsOneVerificationAgainstADecoy(): void
    {
        self::assertInvalidCredentials($this->provider->login(new Credentials('nobody@example.com', self::PASSWORD)));
        self::assertSame([1, 1], [$this->hasher->hashed, $this->hasher->verified]);

        self::assertInvalidCredentials($this->provider->login(new Credentials('nobody@example.com', self::PASSWORD)));
        self::assertSame([1, 2], [$this->hasher->hashed, $this->hasher->verified], 'the decoy is made once');
    }

    #[Test]
    #[Group('fail-closed')]
    public function accountWithoutPasswordAnswersLikeAnUnknownOne(): void
    {
        self::assertInvalidCredentials($this->provider->login(new Credentials('bob@example.com', self::PASSWORD)));
        self::assertSame([1, 1], [$this->hasher->hashed, $this->hasher->verified]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function malformedCredentialsAreRefusedBeforeAnyLookup(): void
    {
        self::assertInvalidCredentials($this->provider->login(new Credentials('ana@example.com', '')));
        self::assertInvalidCredentials($this->provider->login(new Credentials('', self::PASSWORD)));
        self::assertSame([], $this->users->lookups);
        self::assertSame(0, $this->hasher->verified);
    }

    #[Test]
    public function outdatedHashIsReplacedAfterARightPassword(): void
    {
        $this->users->accounts['ana@example.com'] = new UserAccount('u-1', new HashedPassword(password_hash(self::PASSWORD, PASSWORD_BCRYPT, ['cost' => 5])));

        $result = $this->provider->login(new Credentials('ana@example.com', self::PASSWORD));

        self::assertTrue($result->isSuccess());
        self::assertArrayHasKey('u-1', $this->users->updatedHashes);
        self::assertTrue(password_verify(self::PASSWORD, $this->users->updatedHashes['u-1']));
        self::assertFalse(password_needs_rehash($this->users->updatedHashes['u-1'], PASSWORD_BCRYPT, ['cost' => 4]));
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $before = time();
        $identity = (new PasswordProvider($this->users, $this->hasher))->login(new Credentials('ana@example.com', self::PASSWORD))->identity;

        self::assertNotNull($identity);
        self::assertGreaterThanOrEqual($before, $identity->claim('auth_time'));
        self::assertLessThanOrEqual(time(), $identity->claim('auth_time'));
    }

    private static function assertInvalidCredentials(LoginResult $result): void
    {
        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertNull($result->identity);
        self::assertInstanceOf(LoginFailedException::class, $result->failure);
        self::assertSame(LoginDeniedException::CODE, $result->failure->getCode());
    }
}
