<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\ValueObject;

use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\HashAlgorithm;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class AccountTest extends TestCase
{
    // ── Credentials ──────────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function credentialSizes(): iterable
    {
        yield 'ordinary' => ['ana@example.com', 'correct horse', true];
        yield 'empty principal' => ['', 'secret', false];
        yield 'empty secret' => ['ana', '', false];
        yield 'principal at the limit' => [str_repeat('a', 254), 'secret', true];
        yield 'principal over the limit' => [str_repeat('a', 255), 'secret', false];
        yield 'secret at the limit' => ['ana', str_repeat('s', 4096), true];
        yield 'secret over the limit' => ['ana', str_repeat('s', 4097), false];
    }

    #[DataProvider('credentialSizes')]
    #[Test]
    public function credentialsAreWellFormedWithinTheirLimits(string $principal, string $secret, bool $expected): void
    {
        self::assertSame($expected, (new Credentials($principal, $secret))->isWellFormed());
    }

    #[Test]
    public function credentialsDefaultToThePasswordProviderAndHideTheSecret(): void
    {
        $credentials = new Credentials('ana', 'correct horse', metadata: ['device' => 'phone']);

        self::assertSame('password', $credentials->provider);
        self::assertSame(
            ['principal' => 'ana', 'provider' => 'password', 'metadata' => ['device' => 'phone'], 'secret' => '[REDACTED]'],
            $credentials->__debugInfo(),
        );
        self::assertStringNotContainsString('correct horse', print_r($credentials, true));
    }

    #[Test]
    public function contextDefaultsToUnknownValues(): void
    {
        $context = new AuthenticationContext();

        self::assertSame(['', '', '', ''], [$context->ipAddress, $context->userAgent, $context->requestId, $context->tenantId]);
    }

    // ── HashedPassword ───────────────────────────────────────────────────

    #[Test]
    public function hashedPasswordReadsItsAlgorithm(): void
    {
        $bcrypt = new HashedPassword(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4]));
        $argon2i = new HashedPassword(password_hash('secret', PASSWORD_ARGON2I, ['memory_cost' => 1024, 'time_cost' => 1]));

        self::assertSame(HashAlgorithm::Bcrypt, $bcrypt->algorithm());
        self::assertNull($argon2i->algorithm());
        self::assertSame(['algorithm' => 'Bcrypt', 'hash' => '[REDACTED]'], $bcrypt->__debugInfo());
        self::assertSame(['algorithm' => 'other', 'hash' => '[REDACTED]'], $argon2i->__debugInfo());
    }

    #[Test]
    public function hashedPasswordRefusesAValueThatIsNotAHash(): void
    {
        $this->expectException(InvalidValueException::class);
        $this->expectExceptionCode(InvalidValueException::CODE);

        new HashedPassword('correct horse');
    }

    // ── UserAccount ──────────────────────────────────────────────────────

    #[Test]
    public function accountBecomesAnIdentityWithoutItsHash(): void
    {
        $account = new UserAccount(
            subject: 'u-42',
            passwordHash: new HashedPassword(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4])),
            roles: ['admin', 'admin', 'editor'],
            claims: ['tid' => 't-1', 'email' => 'ana@example.com', 'auth_time' => 1],
        );

        $identity = $account->identity(AuthenticationScheme::Password, new \DateTimeImmutable('@1800000000'));

        self::assertSame(['admin', 'editor'], $account->roles);
        self::assertSame('u-42', $identity->subject);
        self::assertSame(AuthenticationScheme::Password, $identity->scheme);
        self::assertSame(['admin', 'editor'], $identity->roles);
        self::assertSame([], $identity->scopes);
        self::assertSame(['tid' => 't-1', 'email' => 'ana@example.com', 'auth_time' => 1800000000], $identity->claims);
    }

    #[Test]
    public function accountHidesItsHashInDumps(): void
    {
        $withHash = new UserAccount('u-42', new HashedPassword(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4])));
        $withoutHash = new UserAccount('u-43');

        self::assertSame('[REDACTED]', $withHash->__debugInfo()['passwordHash']);
        self::assertNull($withoutHash->__debugInfo()['passwordHash']);
        self::assertSame(['subject' => 'u-43', 'roles' => [], 'claims' => [], 'passwordHash' => null], $withoutHash->__debugInfo());
    }

    #[Test]
    public function accountNeedsASubject(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('UserAccount: the subject must not be empty');

        new UserAccount('');
    }
}
