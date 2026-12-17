<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Credential;

use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use PHPUnit\Framework\TestCase;

final class CredentialTest extends TestCase
{
    // ── BearerToken ──────────────────────────────────────────────────────

    public function testBearerTokenScheme(): void
    {
        $token = new BearerToken('abc.def.ghi');
        self::assertSame(AuthenticationScheme::Bearer, $token->scheme());
        self::assertSame('abc.def.ghi', $token->token);
    }

    public function testBearerTokenIsJwtFormat(): void
    {
        self::assertTrue((new BearerToken('a.b.c'))->isJwtFormat());
        self::assertFalse((new BearerToken('opaque-token'))->isJwtFormat());
        self::assertFalse((new BearerToken('a.b'))->isJwtFormat());
    }

    // ── BasicCredential ──────────────────────────────────────────────────

    public function testBasicCredentialScheme(): void
    {
        $cred = new BasicCredential('user', 'pass');
        self::assertSame(AuthenticationScheme::Basic, $cred->scheme());
        self::assertSame('user', $cred->username);
        self::assertSame('pass', $cred->password);
    }

    public function testBasicFromBase64Valid(): void
    {
        $encoded = base64_encode('admin:secret123');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('admin', $cred->username);
        self::assertSame('secret123', $cred->password);
    }

    public function testBasicFromBase64InvalidBase64ReturnsNull(): void
    {
        self::assertNull(BasicCredential::fromBase64('!!!invalid!!!'));
    }

    public function testBasicFromBase64NoColonReturnsNull(): void
    {
        $encoded = base64_encode('nocolon');
        self::assertNull(BasicCredential::fromBase64($encoded));
    }

    public function testBasicFromBase64EmptyPasswordAllowed(): void
    {
        $encoded = base64_encode('user:');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('user', $cred->username);
        self::assertSame('', $cred->password);
    }

    public function testBasicFromBase64PasswordWithColon(): void
    {
        $encoded = base64_encode('user:pass:with:colons');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('user', $cred->username);
        self::assertSame('pass:with:colons', $cred->password);
    }

    // ── ApiKeyCredential ─────────────────────────────────────────────────

    public function testApiKeyCredentialScheme(): void
    {
        $cred = new ApiKeyCredential('sk_live_abc123');
        self::assertSame(AuthenticationScheme::ApiKey, $cred->scheme());
        self::assertSame('sk_live_abc123', $cred->key);
        self::assertSame('header', $cred->source);
    }

    public function testApiKeyCredentialFromQuery(): void
    {
        $cred = new ApiKeyCredential('key123', 'query');
        self::assertSame('query', $cred->source);
    }

    // ── ClientCertCredential ─────────────────────────────────────────────

    public function testClientCertCredentialScheme(): void
    {
        $cred = new ClientCertCredential('CN=svc-a,O=Corp');
        self::assertSame(AuthenticationScheme::ClientCert, $cred->scheme());
        self::assertSame('CN=svc-a,O=Corp', $cred->subjectDn);
    }

    public function testClientCertCommonName(): void
    {
        $cred = new ClientCertCredential('CN=my-service,O=Acme');
        self::assertSame('my-service', $cred->commonName());
    }

    public function testClientCertCommonNameEmpty(): void
    {
        $cred = new ClientCertCredential('O=Acme');
        self::assertSame('', $cred->commonName());
    }
}
