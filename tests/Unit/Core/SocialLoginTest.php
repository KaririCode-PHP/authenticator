<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\SocialLogin;
use KaririCode\Authenticator\Core\Token\Base64Url;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\ForeignIdentityException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\LoginContextExpiredException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\LoginProviderFailedException;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Tests\Fixture\FakeSocialProvider;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\InMemoryExternalAccounts;
use KaririCode\Authenticator\ValueObject\ExternalIdentity;
use KaririCode\Authenticator\ValueObject\SocialAuthorization;
use KaririCode\Authenticator\ValueObject\UserAccount;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SocialLoginTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[Test]
    public function beginDrawsAStateAndAnS256Pkce(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $social = new SocialLogin(new InMemoryExternalAccounts(), new FrozenClock(self::NOW), $google);

        $pending = $social->begin('google', ['openid', 'email']);
        $again = $social->begin('google');

        self::assertSame('google', $pending->provider);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', $pending->state);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', $pending->codeVerifier);
        self::assertSame([$pending->state, Base64Url::encode(hash('sha256', $pending->codeVerifier, true)), ['openid', 'email']], $google->requests[0]);
        self::assertSame('https://idp.example/authorize?' . http_build_query(['state' => $pending->state, 'code_challenge' => $google->requests[0][1]]), $pending->url);
        self::assertSame([], $google->requests[1][2]);
        self::assertNotSame($pending->state, $again->state);
        self::assertNotSame($pending->codeVerifier, $again->codeVerifier);
    }

    #[Test]
    public function beginWithAnUnknownProviderFailsLoudly(): void
    {
        $this->expectException(ProviderNotRegisteredException::class);
        $this->expectExceptionCode(ProviderNotRegisteredException::CODE);

        (new SocialLogin(new InMemoryExternalAccounts()))->begin('google');
    }

    #[Test]
    public function twoProvidersWithOneNameAreRefused(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('SocialLogin: two providers serve the same key');

        new SocialLogin(new InMemoryExternalAccounts(), null, new FakeSocialProvider('google', self::external()), new FakeSocialProvider('google', self::external()));
    }

    #[Test]
    public function linkedIdentityLogsItsAccountIn(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $social = new SocialLogin(new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1', roles: ['admin'])]), new FrozenClock(self::NOW), $google);
        $pending = $social->begin('google');

        $result = $social->complete($pending, 'code-1', $pending->state);

        self::assertSame(LoginStatus::Succeeded, $result->status);
        self::assertSame(AuthenticationLevel::Password, $result->level);
        self::assertSame('u-1', $result->identity?->subject);
        self::assertSame(AuthenticationScheme::Federated, $result->identity->scheme);
        self::assertSame(['auth_time' => self::NOW], $result->identity->claims);
        self::assertSame([['code-1', $pending->codeVerifier]], $google->exchanges);
    }

    #[Test]
    public function linkNeedsNoVerifiedEmailAndSkipsRegistration(): void
    {
        $accounts = new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1')], new UserAccount('u-7'));
        $unverified = new SocialLogin($accounts, null, new FakeSocialProvider('google', new ExternalIdentity('google', 'g-1')));
        $verified = new SocialLogin($accounts, null, new FakeSocialProvider('google', self::external()));
        $first = $unverified->begin('google');
        $second = $verified->begin('google');

        self::assertSame('u-1', $unverified->complete($first, 'code-1', $first->state)->identity?->subject);
        self::assertSame('u-1', $verified->complete($second, 'code-2', $second->state)->identity?->subject);
        self::assertSame([], $accounts->registered);
    }

    #[Test]
    #[Group('fail-closed')]
    public function stateMismatchIsRefusedBeforeTheCodeIsRedeemed(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $social = new SocialLogin(new InMemoryExternalAccounts(), null, $google);
        $pending = $social->begin('google');

        self::assertFailure(LoginContextExpiredException::CODE, $social->complete($pending, 'code-1', 'forged'));
        self::assertSame([], $google->exchanges);
    }

    #[Test]
    #[Group('fail-closed')]
    public function withSeveralProvidersTheCallbackMustNameItsProvider(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $github = new FakeSocialProvider('github', new ExternalIdentity('github', 'h-1', 'ana@example.com'));
        $social = new SocialLogin(new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1')]), null, $google, $github);
        $pending = $social->begin('google');

        $unnamed = $social->complete($pending, 'code-1', $pending->state);

        self::assertSame(LoginStatus::ProviderUnavailable, $unnamed->status);
        self::assertSame(InvalidValueException::CODE, $unnamed->failure?->getCode());
        self::assertSame(
            'SocialLogin: with more than one provider, complete() needs the provider whose redirect URI received the response (RFC 9700 §4.4.2)',
            $unnamed->failure->getMessage(),
        );
        self::assertSame([], $google->exchanges);
        self::assertSame('u-1', $social->complete($pending, 'code-1', $pending->state, 'google')->identity?->subject);
        self::assertSame([['code-1', $pending->codeVerifier]], $google->exchanges);
    }

    #[Test]
    #[Group('fail-closed')]
    public function responseReceivedForAnotherProviderIsRefusedBeforeTheCodeIsRedeemed(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $github = new FakeSocialProvider('github', new ExternalIdentity('github', 'h-1', 'ana@example.com'));
        $social = new SocialLogin(new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1')]), null, $google, $github);
        $pending = $social->begin('google');

        self::assertFailure(LoginContextExpiredException::CODE, $social->complete($pending, 'code-1', $pending->state, 'github'));
        self::assertSame([], $google->exchanges);
        self::assertSame([], $github->exchanges);
    }

    #[Test]
    public function withOneProviderTheCallbackMayNameItsProvider(): void
    {
        $google = new FakeSocialProvider('google', self::external());
        $social = new SocialLogin(new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1')]), null, $google);
        $pending = $social->begin('google');

        self::assertFailure(LoginContextExpiredException::CODE, $social->complete($pending, 'code-1', $pending->state, 'github'));
        self::assertFailure(LoginContextExpiredException::CODE, $social->complete($pending, 'code-1', 'forged', 'google'));
        self::assertSame([], $google->exchanges);
        self::assertSame('u-1', $social->complete($pending, 'code-1', $pending->state, 'google')->identity?->subject);
    }

    #[Test]
    #[Group('fail-closed')]
    public function pendingLoginForAProviderNoLongerConfigured(): void
    {
        $result = (new SocialLogin(new InMemoryExternalAccounts()))->complete(new SocialAuthorization('google', 'https://idp.example', 's', 'v'), 'code-1', 's');

        self::assertSame(LoginStatus::ProviderUnavailable, $result->status);
        self::assertSame(ProviderNotRegisteredException::CODE, $result->failure?->getCode());
    }

    #[Test]
    #[Group('fail-closed')]
    public function providerFailureRefusesWithItsCause(): void
    {
        $cause = new \RuntimeException('invalid_grant');
        $social = new SocialLogin(new InMemoryExternalAccounts(), null, new FakeSocialProvider('google', $cause));
        $pending = $social->begin('google');

        $result = $social->complete($pending, 'code-1', $pending->state);

        self::assertFailure(LoginProviderFailedException::CODE, $result);
        self::assertSame($cause, $result->failure?->getPrevious());
    }

    #[Test]
    #[Group('fail-closed')]
    public function identityNamingAnotherProviderIsRefused(): void
    {
        $social = new SocialLogin(new InMemoryExternalAccounts(['github|g-1' => new UserAccount('u-1')]), null, new FakeSocialProvider('google', new ExternalIdentity('github', 'g-1', 'ana@example.com')));
        $pending = $social->begin('google');

        self::assertFailure(ForeignIdentityException::CODE, $social->complete($pending, 'code-1', $pending->state));
    }

    #[Test]
    public function unlinkedVerifiedIdentityIsRegistered(): void
    {
        $accounts = new InMemoryExternalAccounts(opens: new UserAccount('u-7'));
        $social = new SocialLogin($accounts, new FrozenClock(self::NOW), new FakeSocialProvider('google', self::external()));
        $pending = $social->begin('google');

        $result = $social->complete($pending, 'code-1', $pending->state);

        self::assertSame('u-7', $result->identity?->subject);
        self::assertEquals([self::external()], $accounts->registered);
        self::assertArrayHasKey('google|g-1', $accounts->links);
    }

    #[Test]
    #[Group('fail-closed')]
    public function registrationCanRefuse(): void
    {
        $accounts = new InMemoryExternalAccounts();
        $social = new SocialLogin($accounts, null, new FakeSocialProvider('google', self::external()));
        $pending = $social->begin('google');

        self::assertFailure(AccountNotFoundException::CODE, $social->complete($pending, 'code-1', $pending->state));
        self::assertCount(1, $accounts->registered);
    }

    #[Test]
    #[Group('fail-closed')]
    public function unverifiedEmailNeverReachesRegistration(): void
    {
        $accounts = new InMemoryExternalAccounts(opens: new UserAccount('u-7'));
        $social = new SocialLogin($accounts, null, new FakeSocialProvider('google', new ExternalIdentity('google', 'g-1')));
        $pending = $social->begin('google');

        self::assertFailure(AccountNotFoundException::CODE, $social->complete($pending, 'code-1', $pending->state));
        self::assertSame([], $accounts->registered);
    }

    #[Test]
    public function systemClockIsTheDefault(): void
    {
        $social = new SocialLogin(new InMemoryExternalAccounts(['google|g-1' => new UserAccount('u-1')]), null, new FakeSocialProvider('google', self::external()));
        $pending = $social->begin('google');
        $before = time();

        $authTime = $social->complete($pending, 'code-1', $pending->state)->identity?->claim('auth_time');

        self::assertGreaterThanOrEqual($before, $authTime);
        self::assertLessThanOrEqual(time(), $authTime);
    }

    #[Test]
    public function externalIdentityNeedsItsProviderAndId(): void
    {
        $identity = new ExternalIdentity('google', 'g-1', 'ana@example.com', ['name' => 'Ana']);
        self::assertSame(['google', 'g-1', 'ana@example.com', ['name' => 'Ana']], [$identity->provider, $identity->externalId, $identity->verifiedEmail, $identity->claims]);

        foreach ([['', 'g-1', 'provider'], ['google', '', 'external identifier']] as [$provider, $externalId, $setting]) {
            try {
                new ExternalIdentity($provider, $externalId);
                self::fail('an empty provider or id must be refused');
            } catch (ConfigurationException $refused) {
                self::assertSame(InvalidValueException::CODE, $refused->getCode());
                self::assertSame(["ExternalIdentity: the {$setting} must not be empty", $setting], [$refused->getMessage(), $refused->setting]);
            }
        }
    }

    #[Test]
    public function pendingLoginHidesItsSecretsFromDumps(): void
    {
        self::assertSame(
            ['provider' => 'google', 'url' => 'https://idp.example', 'state' => '[REDACTED]', 'codeVerifier' => '[REDACTED]'],
            (new SocialAuthorization('google', 'https://idp.example', 'state-1', 'verifier-1'))->__debugInfo(),
        );
    }

    private static function external(): ExternalIdentity
    {
        return new ExternalIdentity('google', 'g-1', 'ana@example.com', ['name' => 'Ana']);
    }

    private static function assertFailure(int $code, LoginResult $result): void
    {
        self::assertSame(LoginStatus::Failed, $result->status);
        self::assertInstanceOf(LoginFailedException::class, $result->failure);
        self::assertSame($code, $result->failure->getCode());
    }
}
