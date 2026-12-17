<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Enum;

use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class EnumTest extends TestCase
{
    // ── AuthenticationScheme ─────────────────────────────────────────────

    #[Test]
    public function schemeValues(): void
    {
        self::assertSame('Bearer', AuthenticationScheme::Bearer->value);
        self::assertSame('Basic', AuthenticationScheme::Basic->value);
        self::assertSame('ApiKey', AuthenticationScheme::ApiKey->value);
        self::assertSame('ClientCert', AuthenticationScheme::ClientCert->value);
    }

    #[Test]
    public function authorizationPrefixForBearerAndBasic(): void
    {
        self::assertSame('Bearer ', AuthenticationScheme::Bearer->authorizationPrefix());
        self::assertSame('Basic ', AuthenticationScheme::Basic->authorizationPrefix());
    }

    #[Test]
    public function authorizationPrefixNullForApiKeyAndCert(): void
    {
        self::assertNull(AuthenticationScheme::ApiKey->authorizationPrefix());
        self::assertNull(AuthenticationScheme::ClientCert->authorizationPrefix());
    }

    // ── FailureReason ────────────────────────────────────────────────────

    #[Test]
    public function failureReasonValues(): void
    {
        self::assertSame('missing_credential', FailureReason::MissingCredential->value);
        self::assertSame('invalid_signature', FailureReason::InvalidSignature->value);
        self::assertSame('expired', FailureReason::Expired->value);
        self::assertSame('replay_detected', FailureReason::ReplayDetected->value);
    }

    #[Test]
    public function clientMessageIsVague(): void
    {
        // Should NOT reveal specific failure details
        self::assertSame('Authentication failed', FailureReason::InvalidSignature->clientMessage());
        self::assertSame('Authentication failed', FailureReason::InvalidApiKey->clientMessage());
        self::assertSame('Authentication failed', FailureReason::ReplayDetected->clientMessage());
    }

    #[Test]
    public function clientMessageForMissingIsSpecific(): void
    {
        self::assertSame('Authentication required', FailureReason::MissingCredential->clientMessage());
    }

    #[Test]
    public function httpStatusCodes(): void
    {
        self::assertSame(401, FailureReason::MissingCredential->httpStatusCode());
        self::assertSame(401, FailureReason::InvalidSignature->httpStatusCode());
        self::assertSame(503, FailureReason::InternalError->httpStatusCode());
    }

    // ── Authorization parsing (RFC 9110 §11.1) ───────────────────────────

    #[DataProvider('authorizationValues')]
    #[Test]
    public function credentialsFromIsCaseInsensitiveOnTheScheme(string $value, ?string $expected): void
    {
        self::assertSame($expected, AuthenticationScheme::Bearer->credentialsFrom($value));
    }

    /** @return iterable<string, array{string, ?string}> */
    public static function authorizationValues(): iterable
    {
        yield 'canonical' => ['Bearer abc.def.ghi', 'abc.def.ghi'];
        yield 'lowercase' => ['bearer abc', 'abc'];
        yield 'uppercase' => ['BEARER abc', 'abc'];
        yield 'extra spaces' => ['Bearer    abc', 'abc'];
        yield 'empty credentials' => ['Bearer ', null];
        yield 'other scheme' => ['Basic YTpi', null];
        yield 'no separator' => ['Bearerabc', null];
    }

    #[Test]
    public function schemesWithoutAuthorizationHeaderNeverMatch(): void
    {
        self::assertNull(AuthenticationScheme::ApiKey->credentialsFrom('ApiKey abc'));
        self::assertNull(AuthenticationScheme::ClientCert->credentialsFrom('ClientCert abc'));
    }

    // ── Error codes ──────────────────────────────────────────────────────

    #[Test]
    public function everyFailureReasonHasAUniqueCodeInItsRange(): void
    {
        $codes = array_map(static fn(FailureReason $r): int => $r->errorCode(), FailureReason::cases());

        self::assertSame($codes, array_unique($codes));
        foreach ($codes as $code) {
            self::assertGreaterThanOrEqual(8410, $code);
            self::assertLessThanOrEqual(8429, $code);
        }
    }

    #[Test]
    public function onlyInternalErrorMapsTo503(): void
    {
        foreach (FailureReason::cases() as $reason) {
            self::assertSame($reason === FailureReason::InternalError ? 503 : 401, $reason->httpStatusCode(), $reason->name);
        }
    }
}
