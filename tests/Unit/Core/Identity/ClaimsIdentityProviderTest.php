<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Identity;

use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Contract\Security\Identity as IdentityContract;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ClaimsIdentityProviderTest extends TestCase
{
    #[Test]
    public function resolvesIdentityFromStandardClaims(): void
    {
        $provider = new ClaimsIdentityProvider();
        $identity = $provider->resolve([
            'sub' => 'user-123',
            'roles' => ['admin', 'editor'],
            'scopes' => ['read', 'write'],
            'iss' => 'auth.example.com',
        ], AuthenticationScheme::Bearer);

        self::assertNotNull($identity);
        self::assertInstanceOf(IdentityContract::class, $identity);
        self::assertSame('user-123', $identity->subject);
        self::assertSame(AuthenticationScheme::Bearer, $identity->scheme);
        self::assertSame(['admin', 'editor'], $identity->roles);
        self::assertSame(['read', 'write'], $identity->scopes);
        self::assertSame('auth.example.com', $identity->claims['iss']);
    }

    #[Test]
    public function returnsNullWhenSubjectMissing(): void
    {
        $provider = new ClaimsIdentityProvider();

        self::assertNull($provider->resolve(['iss' => 'test'], AuthenticationScheme::Bearer));
    }

    #[Test]
    public function returnsNullWhenSubjectIsEmpty(): void
    {
        $provider = new ClaimsIdentityProvider();

        self::assertNull($provider->resolve(['sub' => ''], AuthenticationScheme::Bearer));
    }

    #[Test]
    public function customClaimKeys(): void
    {
        $provider = new ClaimsIdentityProvider(
            subjectClaim: 'user_id',
            rolesClaim: 'permissions',
            scopesClaim: 'access',
        );

        $identity = $provider->resolve([
            'user_id' => 'key-456',
            'permissions' => ['billing'],
            'access' => ['invoice.read'],
        ], AuthenticationScheme::ApiKey);

        self::assertNotNull($identity);
        self::assertSame('key-456', $identity->subject);
        self::assertSame(AuthenticationScheme::ApiKey, $identity->scheme);
        self::assertSame(['billing'], $identity->roles);
        self::assertSame(['invoice.read'], $identity->scopes);
    }

    #[Test]
    public function OAuth2SpaceSeparatedScopeFallback(): void
    {
        $provider = new ClaimsIdentityProvider();
        $identity = $provider->resolve([
            'sub' => 'user-1',
            'scope' => 'openid profile email',
        ], AuthenticationScheme::Bearer);

        self::assertNotNull($identity);
        self::assertSame(['openid', 'profile', 'email'], $identity->scopes);
    }

    #[Test]
    public function nonArrayRolesIgnored(): void
    {
        $provider = new ClaimsIdentityProvider();
        $identity = $provider->resolve([
            'sub' => 'user-1',
            'roles' => 'not-an-array',
        ], AuthenticationScheme::Bearer);

        self::assertNotNull($identity);
        self::assertSame([], $identity->roles);
    }

    #[Test]
    public function nonStringSubjectIgnored(): void
    {
        $provider = new ClaimsIdentityProvider();

        self::assertNull($provider->resolve(['sub' => 42], AuthenticationScheme::Bearer));
    }

    #[Test]
    public function mixedTypeRolesFiltered(): void
    {
        $provider = new ClaimsIdentityProvider();
        $identity = $provider->resolve([
            'sub' => 'user-1',
            'roles' => ['admin', 42, 'editor', null, true],
        ], AuthenticationScheme::Bearer);

        self::assertNotNull($identity);
        self::assertSame(['admin', 'editor'], $identity->roles);
    }

    #[Test]
    public function schemeComesFromThePipelineNotFromConfiguration(): void
    {
        $provider = new ClaimsIdentityProvider();

        self::assertSame(AuthenticationScheme::ClientCert, $provider->resolve(['sub' => 'CN=svc'], AuthenticationScheme::ClientCert)?->scheme);
        self::assertSame(AuthenticationScheme::Bearer, $provider->resolve(['sub' => 'u'], AuthenticationScheme::Bearer)?->scheme);
    }

    #[Test]
    public function emptyScopeEntriesAreDropped(): void
    {
        $identity = (new ClaimsIdentityProvider())->resolve(['sub' => 'u', 'scope' => 'read  write '], AuthenticationScheme::Bearer);

        self::assertSame(['read', 'write'], $identity?->scopes);
    }
}
