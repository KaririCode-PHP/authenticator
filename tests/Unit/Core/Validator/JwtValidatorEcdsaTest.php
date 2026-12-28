<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * ES256/384/512 round trips against real OpenSSL keys. ES512 guards the
 * DER long-form length fix (X.690 §8.1.3): its SEQUENCE is longer than
 * 127 bytes, so a short-form length byte made every ES512 token fail.
 */
final class JwtValidatorEcdsaTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    /** @return iterable<string, array{string, string}> */
    public static function curves(): iterable
    {
        yield 'ES256' => ['ES256', 'prime256v1'];
        yield 'ES384' => ['ES384', 'secp384r1'];
        yield 'ES512' => ['ES512', 'secp521r1'];
    }

    #[DataProvider('curves')]
    #[Test]
    public function validEcdsaTokenRoundTrip(string $alg, string $curve): void
    {
        $pair = Jwt::ecKeyPair($curve);
        $token = Jwt::asymmetric(['sub' => 'ec-user', 'exp' => self::NOW + 60], $pair['private'], $alg);

        $result = $this->validator($pair['public'], $alg)->validate(new BearerToken($token));

        self::assertTrue($result->valid, $result->detail);
        self::assertSame('ec-user', $result->claims['sub']);
    }

    #[DataProvider('curves')]
    #[Test]
    #[Group('fail-closed')]
    public function tamperedEcdsaSignatureRejected(string $alg, string $curve): void
    {
        $pair = Jwt::ecKeyPair($curve);
        [$header, $payload, $signature] = explode('.', Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $pair['private'], $alg));
        $bytes = base64_decode(strtr($signature, '-_', '+/'));
        $bytes[5] = chr(ord($bytes[5]) ^ 0x01);

        $result = $this->validator($pair['public'], $alg)->validate(new BearerToken("{$header}.{$payload}." . Jwt::b64($bytes)));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
    }

    #[DataProvider('curves')]
    #[Test]
    #[Group('fail-closed')]
    public function rejectsKeyOnAnotherCurve(string $alg, string $curve): void
    {
        $signing = Jwt::ecKeyPair($curve);
        $otherCurve = $curve === 'prime256v1' ? 'secp384r1' : 'prime256v1';
        $token = Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $signing['private'], $alg);

        $result = $this->validator(Jwt::ecKeyPair($otherCurve)['public'], $alg)->validate(new BearerToken($token));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('RFC 7518 §3.4', $result->detail);
    }

    #[Test]
    #[Group('fail-closed')]
    public function ecdsaTokenRejectedWhenAlgNotAllowed(): void
    {
        $pair = Jwt::ecKeyPair('prime256v1');
        $token = Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $pair['private'], 'ES256');

        $result = $this->validator($pair['public'], 'RS256')->validate(new BearerToken($token));

        self::assertSame(FailureReason::UnsupportedAlgorithm, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsWrongSignatureLength(): void
    {
        $pair = Jwt::ecKeyPair('prime256v1');
        [$header, $payload] = explode('.', Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $pair['private'], 'ES256'));

        $result = $this->validator($pair['public'], 'ES256')->validate(new BearerToken("{$header}.{$payload}." . Jwt::b64(str_repeat("\x01", 63))));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
    }

    private function validator(string $publicKey, string $alg): JwtValidator
    {
        return new JwtValidator(['default' => $publicKey], new JwtValidationPolicy(allowedAlgorithms: [$alg]), clock: new FrozenClock(self::NOW));
    }
}
