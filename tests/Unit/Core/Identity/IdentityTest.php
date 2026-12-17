<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Identity;

use KaririCode\Authenticator\Core\Identity\AnonymousIdentity;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Contract\Security\Identity as IdentityContract;
use KaririCode\Contract\Security\Identity as SecurityIdentity;
use PHPUnit\Framework\TestCase;

final class IdentityTest extends TestCase
{
    // ── Contract Compliance ──────────────────────────────────────────────

    public function testIdentityImplementsContract(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer);

        self::assertInstanceOf(IdentityContract::class, $identity);
    }

    public function testAnonymousImplementsContract(): void
    {
        $anon = new AnonymousIdentity();

        self::assertInstanceOf(IdentityContract::class, $anon);
    }

    // ── Identity ─────────────────────────────────────────────────────────

    public function testConstructorSetsAllFields(): void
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

    public function testHasRoleReturnsTrueForExistingRole(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['admin', 'user']);

        self::assertTrue($identity->hasRole('admin'));
        self::assertTrue($identity->hasRole('user'));
        self::assertFalse($identity->hasRole('superadmin'));
    }

    public function testHasScopeReturnsTrueForExistingScope(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, scopes: ['read', 'write']);

        self::assertTrue($identity->hasScope('read'));
        self::assertFalse($identity->hasScope('delete'));
    }

    public function testHasAnyRoleReturnsTrueIfOneMatches(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['editor']);

        self::assertTrue($identity->hasAnyRole('admin', 'editor'));
        self::assertFalse($identity->hasAnyRole('admin', 'superadmin'));
    }

    public function testHasAnyRoleReturnsFalseForEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['editor']);

        self::assertFalse($identity->hasAnyRole());
    }

    public function testHasAllScopesReturnsTrueIfAllMatch(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, scopes: ['read', 'write', 'delete']);

        self::assertTrue($identity->hasAllScopes('read', 'write'));
        self::assertFalse($identity->hasAllScopes('read', 'admin'));
    }

    public function testHasAllScopesReturnsTrueForEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer);

        self::assertTrue($identity->hasAllScopes());
    }

    public function testClaimReturnsValueOrDefault(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, claims: ['org' => 'Acme']);

        self::assertSame('Acme', $identity->claim('org'));
        self::assertNull($identity->claim('missing'));
        self::assertSame('fallback', $identity->claim('missing', 'fallback'));
    }

    public function testDefaultsAreEmpty(): void
    {
        $identity = new Identity('u', AuthenticationScheme::ApiKey);

        self::assertSame([], $identity->roles);
        self::assertSame([], $identity->scopes);
        self::assertSame([], $identity->claims);
    }

    // ── AnonymousIdentity ────────────────────────────────────────────────

    public function testAnonymousIsAlwaysAnonymous(): void
    {
        $anon = new AnonymousIdentity();

        self::assertTrue($anon->isAnonymous());
        self::assertSame('anonymous', $anon->subject);
        self::assertSame([], $anon->roles);
        self::assertSame([], $anon->scopes);
        self::assertSame([], $anon->claims);
    }

    public function testAnonymousHasNoRolesOrScopes(): void
    {
        $anon = new AnonymousIdentity();

        self::assertFalse($anon->hasRole('admin'));
        self::assertFalse($anon->hasScope('read'));
        self::assertFalse($anon->hasAnyRole('admin', 'user'));
    }

    public function testAnonymousClaimAlwaysReturnsDefault(): void
    {
        $anon = new AnonymousIdentity();

        self::assertNull($anon->claim('anything'));
        self::assertSame('default', $anon->claim('anything', 'default'));
    }

    public function testAnonymousHasAllScopesReturnsTrueForEmpty(): void
    {
        $anon = new AnonymousIdentity();

        // Vacuous truth: no scopes requested → trivially satisfied
        self::assertTrue($anon->hasAllScopes());
    }

    public function testAnonymousHasAllScopesReturnsFalseForNonEmpty(): void
    {
        $anon = new AnonymousIdentity();

        self::assertFalse($anon->hasAllScopes('read'));
    }

    // ── kariricode/contract 2.11.0 Security\Identity ─────────────────────

    public function testBothIdentitiesImplementTheEcosystemContract(): void
    {
        self::assertInstanceOf(SecurityIdentity::class, new Identity('u', AuthenticationScheme::Bearer));
        self::assertInstanceOf(SecurityIdentity::class, new AnonymousIdentity());
    }

    public function testAPresentNullClaimIsNotReplacedByTheDefault(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, claims: ['tenant' => null]);

        self::assertNull($identity->claim('tenant', 'fallback'));
        self::assertSame('fallback', $identity->claim('absent', 'fallback'));
    }

    public function testDuplicateRolesAndScopesAreDropped(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['admin', 'ops', 'admin'], scopes: ['read', 'read']);

        self::assertSame(['admin', 'ops'], $identity->roles);
        self::assertSame(['read'], $identity->scopes);
    }

    public function testDuplicateRolesAndScopesCollapseIntoAList(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer, roles: ['a', 'a', 'b'], scopes: ['x', 'y', 'x']);

        self::assertSame(['a', 'b'], $identity->roles);
        self::assertSame(['x', 'y'], $identity->scopes);
    }
}
