<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Identity;

use KaririCode\Authenticator\Core\Identity\AnonymousIdentity;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Contract\Security\Identity as IdentityContract;
use KaririCode\Contract\Security\Identity as SecurityIdentity;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class IdentityTest extends TestCase
{
    // ── Contract Compliance ──────────────────────────────────────────────

    #[Test]
    public function identityImplementsContract(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer);

        self::assertInstanceOf(IdentityContract::class, $identity);
    }

    #[Test]
    public function anonymousImplementsContract(): void
    {
        $anon = new AnonymousIdentity();

        self::assertInstanceOf(IdentityContract::class, $anon);
    }

    // ── Identity ─────────────────────────────────────────────────────────

    #[Test]
    public function constructorSetsAllFields(): void
    {
        $identity = new Identity(
            subject: 'user-123',
            scheme: AuthenticationScheme::Bearer,
            roles: ['admin', 'editor'],
            scopes: ['read', 'write'],
            claims: ['sub' => 'user-123', 'iss' => 'auth.example.com'],
        );

        self::assertSame('user-123', $identity->subject);
        self::assertSame(AuthenticationScheme::Bearer, $identity->scheme);
        self::assertSame(['admin', 'editor'], $identity->roles);
        self::assertSame(['read', 'write'], $identity->scopes);
        self::assertSame('auth.example.com', $identity->claims['iss']);
        self::assertFalse($identity->isAnonymous());
    }

    #[Test]
    public function hasRoleReturnsTrueForExistingRole(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['admin', 'user']);

        self::assertTrue($identity->hasRole('admin'));
        self::assertTrue($identity->hasRole('user'));
        self::assertFalse($identity->hasRole('superadmin'));
    }

    #[Test]
    public function hasScopeReturnsTrueForExistingScope(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, scopes: ['read', 'write']);

        self::assertTrue($identity->hasScope('read'));
        self::assertFalse($identity->hasScope('delete'));
    }

    #[Test]
    public function hasAnyRoleReturnsTrueIfOneMatches(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['editor']);

        self::assertTrue($identity->hasAnyRole('admin', 'editor'));
        self::assertFalse($identity->hasAnyRole('admin', 'superadmin'));
    }

    #[Test]
    public function hasAnyRoleReturnsFalseForEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['editor']);

        self::assertFalse($identity->hasAnyRole());
    }

    #[Test]
    public function hasAllScopesReturnsTrueIfAllMatch(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, scopes: ['read', 'write', 'delete']);

        self::assertTrue($identity->hasAllScopes('read', 'write'));
        self::assertFalse($identity->hasAllScopes('read', 'admin'));
    }

    #[Test]
    public function hasAllScopesReturnsTrueForEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer);

        self::assertTrue($identity->hasAllScopes());
    }

    #[Test]
    public function claimReturnsValueOrDefault(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, claims: ['org' => 'Acme']);

        self::assertSame('Acme', $identity->claim('org'));
        self::assertNull($identity->claim('missing'));
        self::assertSame('fallback', $identity->claim('missing', 'fallback'));
    }

    #[Test]
    public function defaultsAreEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::ApiKey);

        self::assertSame([], $identity->roles);
        self::assertSame([], $identity->scopes);
        self::assertSame([], $identity->claims);
    }

    // ── AnonymousIdentity ────────────────────────────────────────────────

    #[Test]
    public function anonymousIsAlwaysAnonymous(): void
    {
        $anon = new AnonymousIdentity();

        self::assertTrue($anon->isAnonymous());
        self::assertSame('anonymous', $anon->subject);
        self::assertSame([], $anon->roles);
        self::assertSame([], $anon->scopes);
        self::assertSame([], $anon->claims);
    }

    #[Test]
    public function anonymousHasNoRolesOrScopes(): void
    {
        $anon = new AnonymousIdentity();

        self::assertFalse($anon->hasRole('admin'));
        self::assertFalse($anon->hasScope('read'));
        self::assertFalse($anon->hasAnyRole('admin', 'user'));
    }

    #[Test]
    public function anonymousClaimAlwaysReturnsDefault(): void
    {
        $anon = new AnonymousIdentity();

        self::assertNull($anon->claim('anything'));
        self::assertSame('default', $anon->claim('anything', 'default'));
    }

    #[Test]
    public function anonymousHasAllScopesReturnsTrueForEmpty(): void
    {
        $anon = new AnonymousIdentity();

        // Vacuous truth: no scopes requested → trivially satisfied
        self::assertTrue($anon->hasAllScopes());
    }

    #[Test]
    public function anonymousHasAllScopesReturnsFalseForNonEmpty(): void
    {
        $anon = new AnonymousIdentity();

        self::assertFalse($anon->hasAllScopes('read'));
    }

    // ── kariricode/contract 2.11.0 Security\Identity ─────────────────────

    #[Test]
    public function bothIdentitiesImplementTheEcosystemContract(): void
    {
        self::assertInstanceOf(SecurityIdentity::class, new Identity('u', AuthenticationScheme::Bearer));
        self::assertInstanceOf(SecurityIdentity::class, new AnonymousIdentity());
    }

    #[Test]
    public function APresentNullClaimIsNotReplacedByTheDefault(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, claims: ['tenant' => null]);

        self::assertNull($identity->claim('tenant', 'fallback'));
        self::assertSame('fallback', $identity->claim('absent', 'fallback'));
    }

    #[Test]
    public function duplicateRolesAndScopesAreDropped(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['admin', 'ops', 'admin'], scopes: ['read', 'read']);

        self::assertSame(['admin', 'ops'], $identity->roles);
        self::assertSame(['read'], $identity->scopes);
    }

    #[Test]
    public function duplicateRolesAndScopesCollapseIntoAList(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['a', 'a', 'b'], scopes: ['x', 'y', 'x']);

        self::assertSame(['a', 'b'], $identity->roles);
        self::assertSame(['x', 'y'], $identity->scopes);
    }
}
