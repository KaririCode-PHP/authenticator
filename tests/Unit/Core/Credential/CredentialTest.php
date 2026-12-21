<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Credential;

use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class CredentialTest extends TestCase
{
    // ── BearerToken ──────────────────────────────────────────────────────

    #[Test]
    public function bearerTokenScheme(): void
    {
        $token = new BearerToken('abc.def.ghi');
        self::assertSame(AuthenticationScheme::Bearer, $token->scheme());
        self::assertSame('abc.def.ghi', $token->token);
    }

    #[Test]
    public function bearerTokenIsJwtFormat(): void
    {
        self::assertTrue((new BearerToken('a.b.c'))->isJwtFormat());
        self::assertFalse((new BearerToken('opaque-token'))->isJwtFormat());
        self::assertFalse((new BearerToken('a.b'))->isJwtFormat());
    }

    // ── BasicCredential ──────────────────────────────────────────────────

    #[Test]
    public function basicCredentialScheme(): void
    {
        $cred = new BasicCredential('user', 'pass');
        self::assertSame(AuthenticationScheme::Basic, $cred->scheme());
        self::assertSame('user', $cred->username);
        self::assertSame('pass', $cred->password);
    }

    #[Test]
    public function basicFromBase64Valid(): void
    {
        $encoded = base64_encode('admin:secret123');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('admin', $cred->username);
        self::assertSame('secret123', $cred->password);
    }

    #[Test]
    public function basicFromBase64InvalidBase64ReturnsNull(): void
    {
        self::assertNull(BasicCredential::fromBase64('!!!invalid!!!'));
    }

    #[Test]
    public function basicFromBase64NoColonReturnsNull(): void
    {
        $encoded = base64_encode('nocolon');
        self::assertNull(BasicCredential::fromBase64($encoded));
    }

    #[Test]
    public function basicFromBase64EmptyPasswordAllowed(): void
    {
        $encoded = base64_encode('user:');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('user', $cred->username);
        self::assertSame('', $cred->password);
    }

    #[Test]
    public function basicFromBase64PasswordWithColon(): void
    {
        $encoded = base64_encode('user:pass:with:colons');
        $cred = BasicCredential::fromBase64($encoded);

        self::assertNotNull($cred);
        self::assertSame('user', $cred->username);
        self::assertSame('pass:with:colons', $cred->password);
    }

    // ── ApiKeyCredential ─────────────────────────────────────────────────

    #[Test]
    public function apiKeyCredentialScheme(): void
    {
        $cred = new ApiKeyCredential('sk_live_abc123');
        self::assertSame(AuthenticationScheme::ApiKey, $cred->scheme());
        self::assertSame('sk_live_abc123', $cred->key);
        self::assertSame('header', $cred->source);
    }

    #[Test]
    public function apiKeyCredentialFromQuery(): void
    {
        $cred = new ApiKeyCredential('key123', 'query');
        self::assertSame('query', $cred->source);
    }

    // ── ClientCertCredential ─────────────────────────────────────────────

    #[Test]
    public function clientCertCredentialScheme(): void
    {
        $cred = new ClientCertCredential('CN=svc-a,O=Corp');
        self::assertSame(AuthenticationScheme::ClientCert, $cred->scheme());
        self::assertSame('CN=svc-a,O=Corp', $cred->subjectDn);
    }

    #[Test]
    public function clientCertCommonName(): void
    {
        $cred = new ClientCertCredential('CN=my-service,O=Acme');
        self::assertSame('my-service', $cred->commonName());
    }

    #[Test]
    public function clientCertCommonNameEmpty(): void
    {
        $cred = new ClientCertCredential('O=Acme');
        self::assertSame('', $cred->commonName());
    }

    // ── Dumps ────────────────────────────────────────────────────────────

    #[Test]
    public function printRRedactsTheSecretOfACredential(): void
    {
        $dump = print_r([
            new BasicCredential('ana', 'the-secret'),
            new ApiKeyCredential('the-secret', source: 'query'),
            new BearerToken('the-secret'),
        ], true);

        self::assertStringNotContainsString('the-secret', $dump);
        self::assertSame(3, substr_count($dump, '[REDACTED]'));
        self::assertStringContainsString('ana', $dump);
        self::assertStringContainsString('query', $dump);
    }
}
