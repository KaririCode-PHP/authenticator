<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Token;

use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\OpenSslJwtSigner;
use KaririCode\Authenticator\Core\Token\RetiredKey;
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use KaririCode\Authenticator\Tests\Fixture\Keys;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class JwtIssuerTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[Test]
    public function tokenCarriesTheRegisteredClaimsAndItsType(): void
    {
        $token = self::issuer()->issue(TokenType::PasswordReset, 'u-42', ['purpose' => 'x', 'sub' => 'forged', 'name' => 'Ana Ç'], 600);
        [$header, $payload] = self::decode($token->value);

        self::assertSame(['alg' => 'HS256', 'typ' => 'password-reset+jwt', 'kid' => 'k1'], $header);
        self::assertSame('u-42', $payload['sub'], 'registered claims win over private ones');
        self::assertSame(['https://auth.example.com', 'https://api.example.com'], [$payload['iss'], $payload['aud']]);
        self::assertSame([self::NOW, self::NOW, self::NOW + 600], [$payload['iat'], $payload['nbf'], $payload['exp']]);
        self::assertSame(['x', 'Ana Ç'], [$payload['purpose'], $payload['name']]);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', (string) $payload['jti']);
        self::assertSame($payload['jti'], $token->jti);
        self::assertSame(TokenType::PasswordReset, $token->type);
        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + 600)), $token->expiresAt);
        self::assertStringContainsString('"iss":"https://auth.example.com"', (string) base64_decode(strtr(explode('.', $token->value)[1], '-_', '+/')), 'slashes are not escaped');
        self::assertStringContainsString('"name":"Ana Ç"', (string) base64_decode(strtr(explode('.', $token->value)[1], '-_', '+/')), 'unicode is not escaped');
        self::assertNotSame($token->jti, self::issuer()->issue(TokenType::PasswordReset, 'u-42', [], 600)->jti);
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function lifetimes(): iterable
    {
        yield 'zero' => [0, false];
        yield 'one second' => [1, true];
        yield 'thirty days' => [TokenPolicy::MAX_LIFETIME_SECONDS, true];
        yield 'past thirty days' => [TokenPolicy::MAX_LIFETIME_SECONDS + 1, false];
    }

    #[DataProvider('lifetimes')]
    #[Test]
    public function lifetimeIsBounded(int $seconds, bool $accepted): void
    {
        if (!$accepted) {
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionMessage('JwtIssuer: the lifetime (s) must be between 1 and 2592000');
        }

        $token = self::issuer()->issue(TokenType::Jwt, 'u-42', [], $seconds);

        self::assertEquals(new \DateTimeImmutable('@' . (self::NOW + $seconds)), $token->expiresAt);
    }

    #[Test]
    public function opaqueTypeIsNotAJwt(): void
    {
        foreach ([static fn(): mixed => self::issuer()->issue(TokenType::Opaque, 'u-42', [], 60), static fn(): mixed => self::issuer()->validator(TokenType::Opaque)] as $call) {
            try {
                $call();
                self::fail('expected a refusal');
            } catch (ConfigurationException $refused) {
                self::assertSame('JwtIssuer: an opaque token is not a JWT', $refused->getMessage());
            }
        }
    }

    #[Test]
    public function issuerAndAudienceAreRequired(): void
    {
        $this->expectExceptionMessage('JwtIssuer: the audience (RFC 8725 §3.9) must not be empty');

        new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32)), 'https://auth.example.com', '');
    }

    #[Test]
    public function emptyIssuerIsRefusedToo(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('JwtIssuer: the issuer (RFC 8725 §3.8) must not be empty');

        new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32)), '', 'https://api.example.com');
    }

    #[Test]
    public function validatorAcceptsItsOwnTypeOnly(): void
    {
        $issuer = self::issuer();
        $reset = $issuer->issue(TokenType::PasswordReset, 'u-42', [], 600)->value;

        self::assertTrue($issuer->validator(TokenType::PasswordReset)->validate(new BearerToken($reset))->valid);
        foreach ([TokenType::Jwt, TokenType::Refresh, TokenType::EmailVerification, TokenType::LoginLink] as $other) {
            self::assertSame(FailureReason::InvalidTokenType, $issuer->validator($other)->validate(new BearerToken($reset))->reason, $other->name);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function validatorDemandsTheIssuerTheAudienceAndTheKey(): void
    {
        $token = self::issuer()->issue(TokenType::Jwt, 'u-42', [], 600)->value;
        $signer = new HmacJwtSigner(str_repeat('k', 32), keyId: 'k1');

        self::assertSame(FailureReason::InvalidIssuer, (new JwtIssuer($signer, 'https://other.example.com', 'https://api.example.com', new SteppingClock(self::NOW)))->validator(TokenType::Jwt)->validate(new BearerToken($token))->reason);
        self::assertSame(FailureReason::InvalidAudience, (new JwtIssuer($signer, 'https://auth.example.com', 'https://other.example.com', new SteppingClock(self::NOW)))->validator(TokenType::Jwt)->validate(new BearerToken($token))->reason);
        self::assertSame(FailureReason::InvalidSignature, (new JwtIssuer(new HmacJwtSigner(str_repeat('x', 32), keyId: 'k1'), 'https://auth.example.com', 'https://api.example.com', new SteppingClock(self::NOW)))->validator(TokenType::Jwt)->validate(new BearerToken($token))->reason);
    }

    #[Test]
    public function validatorFollowsTheClockAndTheReplayGuard(): void
    {
        $clock = new SteppingClock(self::NOW);
        $issuer = new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32), keyId: 'k1'), 'https://auth.example.com', 'https://api.example.com', $clock);
        $token = new BearerToken($issuer->issue(TokenType::Jwt, 'u-42', [], 60)->value);
        $guarded = $issuer->validator(TokenType::Jwt, new InMemoryReplayGuard(clock: $clock));

        self::assertTrue($guarded->validate($token)->valid);
        self::assertSame(FailureReason::ReplayDetected, $guarded->validate($token)->reason);
        $clock->advance(60 + 30);
        self::assertSame(FailureReason::Expired, $issuer->validator(TokenType::Jwt)->validate($token)->reason);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private static function issuer(): JwtIssuer
    {
        return new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32), keyId: 'k1'), 'https://auth.example.com', 'https://api.example.com', new SteppingClock(self::NOW));
    }

    /**
     * @return array{array<string, mixed>, array<string, mixed>}
     */
    private static function decode(string $token): array
    {
        [$header, $payload] = array_map(
            static fn(string $segment): mixed => json_decode((string) base64_decode(strtr($segment, '-_', '+/')), true),
            array_slice(explode('.', $token), 0, 2),
        );
        \assert(is_array($header) && is_array($payload));

        /** @var array{array<string, mixed>, array<string, mixed>} */
        return [$header, $payload];
    }

    // ── Key rotation (ADR-016) ───────────────────────────────────────────

    #[Test]
    public function aRetiredKeyVerifiesTheTokensItSigned(): void
    {
        $clock = new SteppingClock(self::NOW);
        $old = new HmacJwtSigner(str_repeat('o', 32), keyId: 'old');
        $before = (new JwtIssuer($old, 'iss', 'aud', $clock))->issue(TokenType::Jwt, 'u-42', [], 60);
        $new = new OpenSslJwtSigner(Keys::ec('prime256v1'), 'ES256', 'new');

        $rotated = new JwtIssuer($new, 'iss', 'aud', $clock, [new RetiredKey('old', 'HS256', str_repeat('o', 32))]);
        $after = $rotated->issue(TokenType::Jwt, 'u-42', [], 60);
        $validator = $rotated->validator(TokenType::Jwt);

        self::assertSame(['alg' => 'ES256', 'typ' => 'at+jwt', 'kid' => 'new'], self::decode($after->value)[0], 'the current key signs');
        self::assertTrue($validator->validate(new BearerToken($before->value))->valid);
        self::assertTrue($validator->validate(new BearerToken($after->value))->valid);
        self::assertFalse((new JwtIssuer($new, 'iss', 'aud', $clock))->validator(TokenType::Jwt)->validate(new BearerToken($before->value))->valid, 'a key left out verifies nothing');
        self::assertSame(FailureReason::InvalidTokenType, $rotated->validator(TokenType::Refresh)->validate(new BearerToken($before->value))->reason);
    }

    /** RFC 8725 §3.1: listing an HMAC key beside an EC key opens no algorithm confusion. */
    #[Test]
    #[Group('fail-closed')]
    public function aPublicKeyIsNeverAnHmacSecretAfterARotation(): void
    {
        $signer = new OpenSslJwtSigner(Keys::ec('prime256v1'), 'ES256', 'new');
        $rotated = new JwtIssuer($signer, 'iss', 'aud', new SteppingClock(self::NOW), [new RetiredKey('old', 'HS256', str_repeat('o', 32))]);
        $forged = Jwt::hmac(['iss' => 'iss', 'aud' => 'aud', 'sub' => 'admin', 'exp' => self::NOW + 60], $signer->verificationKey(), header: ['kid' => 'new', 'typ' => 'at+jwt']);

        self::assertSame(FailureReason::InvalidSignature, $rotated->validator(TokenType::Jwt)->validate(new BearerToken($forged))->reason);
    }

    /** @param list<string> $keyIds */
    #[DataProvider('repeatedKeyIds')]
    #[Test]
    public function eachKeyNeedsAKidOfItsOwn(array $keyIds): void
    {
        $retired = array_map(static fn(string $keyId): RetiredKey => new RetiredKey($keyId, 'HS256', str_repeat('o', 32)), $keyIds);

        $this->expectExceptionObject(UnusableSigningKeyException::duplicateKeyId('HS256'));

        new JwtIssuer(new HmacJwtSigner(str_repeat('n', 32), keyId: 'k1'), 'iss', 'aud', null, $retired);
    }

    /** @return iterable<string, array{list<string>}> */
    public static function repeatedKeyIds(): iterable
    {
        yield 'the signer\'s' => [['k1']];
        yield 'another retired key\'s' => [['k0', 'k0']];
    }

    /** @param class-string<ConfigurationException> $exception */
    #[DataProvider('unusableRetiredKeys')]
    #[Test]
    public function aRetiredKeyIsCheckedWhenItIsListed(string $keyId, string $algorithm, string $key, string $exception): void
    {
        $this->expectException($exception);

        new RetiredKey($keyId, $algorithm, $key);
    }

    /** @return iterable<string, array{string, string, string, class-string<ConfigurationException>}> */
    public static function unusableRetiredKeys(): iterable
    {
        yield 'no kid' => ['', 'HS256', 'k', UnusableSigningKeyException::class];
        yield 'alg none' => ['k', 'none', 'k', UnsupportedSigningAlgorithmException::class];
        yield 'no key' => ['k', 'HS256', '', InvalidSigningKeyException::class];
    }

    #[Test]
    public function aRetiredKeyStaysOutOfDumps(): void
    {
        self::assertSame(['keyId' => 'k', 'algorithm' => 'HS256', 'verificationKey' => '[REDACTED]'], (new RetiredKey('k', 'HS256', 'secret'))->__debugInfo());
    }
}
