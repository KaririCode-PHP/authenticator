<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class JwtValidatorTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    // ── supports() ───────────────────────────────────────────────────────

    public function testSupportsJwtBearerToken(): void
    {
        self::assertTrue($this->hs256()->supports(new BearerToken('a.b.c')));
    }

    public function testDoesNotSupportOpaqueBearerToken(): void
    {
        self::assertFalse($this->hs256()->supports(new BearerToken('opaque-token')));
    }

    public function testDoesNotSupportOtherCredentialTypes(): void
    {
        self::assertFalse($this->hs256()->supports(new ApiKeyCredential('key')));
    }

    // ── Success paths ────────────────────────────────────────────────────

    public function testValidHs256Token(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'user-1', 'iss' => 'test']));

        self::assertTrue($result->valid);
        self::assertSame('user-1', $result->claims['sub']);
        self::assertSame('test', $result->claims['iss']);
    }

    #[DataProvider('hmacAlgorithms')]
    public function testEveryHmacVariantVerifies(string $alg): void
    {
        $validator = $this->validator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: [$alg]));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], alg: $alg);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    /** @return iterable<string, array{string}> */
    public static function hmacAlgorithms(): iterable
    {
        yield 'HS256' => ['HS256'];
        yield 'HS384' => ['HS384'];
        yield 'HS512' => ['HS512'];
    }

    #[DataProvider('rsaAlgorithms')]
    public function testRsaTokenRoundTrip(string $alg): void
    {
        $pair = Jwt::rsaKeyPair();
        $validator = $this->validator(['default' => $pair['public']], new JwtValidationPolicy(allowedAlgorithms: [$alg]));
        $token = Jwt::asymmetric(['sub' => 'rsa-user', 'exp' => self::NOW + 60], $pair['private'], $alg);

        $result = $validator->validate(new BearerToken($token));

        self::assertTrue($result->valid, $result->detail);
        self::assertSame('rsa-user', $result->claims['sub']);
    }

    /** @return iterable<string, array{string}> */
    public static function rsaAlgorithms(): iterable
    {
        yield 'RS256' => ['RS256'];
        yield 'RS384' => ['RS384'];
        yield 'RS512' => ['RS512'];
    }

    public function testValidTokenWithKidKeySelection(): void
    {
        $other = str_repeat('o', 40);
        $validator = $this->validator(['k1' => Jwt::SECRET, 'k2' => $other], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $other, header: ['kid' => 'k2']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    public function testFallsBackToDefaultKeyForUnknownKid(): void
    {
        $validator = $this->validator(['default' => Jwt::SECRET, 'k1' => str_repeat('x', 40)], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    /** Regression: reset() on the readonly key map threw an Error in 4.0. */
    public function testFallsBackToSingleKey(): void
    {
        $validator = $this->validator(['only' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown-kid']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    public function testRejectsUnknownKidWithMultipleKeys(): void
    {
        $validator = $this->validator(['a' => Jwt::SECRET, 'b' => str_repeat('b', 40)], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown-kid']);

        self::assertSame(FailureReason::UnknownKeyId, $validator->validate(new BearerToken($token))->reason);
    }

    public function testKeysNamedInTheHeaderAreIgnored(): void
    {
        $attackerSecret = str_repeat('e', 32);
        $token = Jwt::hmac(['sub' => 'admin', 'exp' => self::NOW + 60], $attackerSecret, header: [
            'jwk' => ['kty' => 'oct', 'k' => Jwt::b64($attackerSecret)],
            'jku' => 'https://attacker.example/jwks.json',
            'x5u' => 'https://attacker.example/cert.pem',
        ]);

        self::assertSame(FailureReason::InvalidSignature, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    public function testRejectedHeaderValuesAreNotRepeated(): void
    {
        $forged = "HS256\n[2026-12-07] login.succeeded admin";
        $claims = ['sub' => 'u', 'exp' => self::NOW + 60];
        $twoKeys = $this->validator(['a' => Jwt::SECRET, 'b' => str_repeat('b', 40)]);

        $algorithm = $this->hs256()->validate(new BearerToken(Jwt::raw(['alg' => $forged, 'typ' => 'JWT'], $claims)));
        $keyId = $twoKeys->validate(new BearerToken(Jwt::hmac($claims, header: ['kid' => $forged])));
        $noKeyId = $twoKeys->validate(new BearerToken(Jwt::hmac($claims)));

        self::assertSame([FailureReason::UnsupportedAlgorithm, 'The alg header names an algorithm outside the allowlist'], [$algorithm->reason, $algorithm->detail]);
        self::assertSame([FailureReason::UnknownKeyId, 'No key for the kid header'], [$keyId->reason, $keyId->detail]);
        self::assertSame([FailureReason::UnknownKeyId, 'No kid header and no default key'], [$noKeyId->reason, $noKeyId->detail]);
    }

    // ── Malformed input ──────────────────────────────────────────────────

    public function testMalformedTokenWrongSegmentCount(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken('a.b'))->reason);
    }

    public function testMalformedTokenInvalidBase64Header(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken('!!!.eyJ9.sig'))->reason);
    }

    public function testMalformedTokenMissingAlgInHeader(): void
    {
        $token = Jwt::raw(['typ' => 'JWT'], ['sub' => 'u']);

        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    public function testRejectsHeaderThatIsAJsonList(): void
    {
        $token = Jwt::b64('["HS256"]') . '.' . Jwt::b64('{}') . '.c2ln';

        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    public function testRejectsPaddedOrNonCanonicalBase64Url(): void
    {
        [$header, $payload, $signature] = explode('.', $this->token(['sub' => 'u'])->token);

        $padded = new BearerToken("{$header}.{$payload}.{$signature}=");
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate($padded)->reason);
    }

    public function testValidateNonBearerReturnsMalformed(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new ApiKeyCredential('key'))->reason);
    }

    // ── Algorithm allowlist ──────────────────────────────────────────────

    public function testRejectsNoneAlgorithm(): void
    {
        $token = Jwt::raw(['alg' => 'none'], ['sub' => 'admin', 'exp' => self::NOW + 60], '');
        $token = rtrim($token, '.') . '.';

        self::assertFalse($this->hs256()->validate(new BearerToken($token))->valid);
    }

    public function testRejectsAlgorithmNotInAllowlist(): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], alg: 'HS512');

        self::assertSame(FailureReason::UnsupportedAlgorithm, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    // ── Signature ────────────────────────────────────────────────────────

    public function testRejectsInvalidSignature(): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], str_repeat('w', 40));

        self::assertSame(FailureReason::InvalidSignature, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    public function testRejectsTamperedPayload(): void
    {
        [$header, , $signature] = explode('.', $this->token(['sub' => 'user'])->token);
        $forged = Jwt::b64((string) json_encode(['sub' => 'admin', 'exp' => self::NOW + 60]));

        $result = $this->hs256()->validate(new BearerToken("{$header}.{$forged}.{$signature}"));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
    }

    // ── Temporal claims ──────────────────────────────────────────────────

    public function testRejectsExpiredToken(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 100]));

        self::assertSame(FailureReason::Expired, $result->reason);
    }

    public function testAcceptsTokenWithinClockSkew(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 20]))->valid);
    }

    public function testRejectsNotYetValidToken(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 100]));

        self::assertSame(FailureReason::NotYetValid, $result->reason);
    }

    public function testAcceptsFloatNumericDates(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW + 60.5]))->valid);
    }

    public function testExpirationIsOptionalWhenPolicyAllowsIt(): void
    {
        $validator = $this->validator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256'], requireExpiration: false));
        $token = Jwt::hmac(['sub' => 'u']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    // ── Issuer / audience / type ─────────────────────────────────────────

    public function testRejectsWrongIssuer(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], issuer: 'auth.example.com'));

        self::assertSame(FailureReason::InvalidIssuer, $validator->validate($this->token(['sub' => 'u', 'iss' => 'evil.com']))->reason);
    }

    public function testAcceptsCorrectIssuer(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], issuer: 'auth.example.com'));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'iss' => 'auth.example.com']))->valid);
    }

    public function testRejectsWrongAudience(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['my-api']));

        self::assertSame(FailureReason::InvalidAudience, $validator->validate($this->token(['sub' => 'u', 'aud' => 'other-api']))->reason);
    }

    public function testRejectsMissingAudienceWhenRequired(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['my-api']));

        self::assertSame(FailureReason::InvalidAudience, $validator->validate($this->token(['sub' => 'u']))->reason);
    }

    public function testAcceptsAudienceInArrayClaim(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['api-b']));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'aud' => ['api-a', 'api-b']]))->valid);
    }

    public function testAcceptsAnyAudienceFromTheAllowlist(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['api-a', 'api-b']));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'aud' => 'api-a']))->valid);
    }

    public function testExplicitTypingAcceptsMatchingTyp(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['typ' => 'application/AT+JWT']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    public function testExplicitTypingRejectsOtherTyp(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'));

        self::assertSame(FailureReason::InvalidTokenType, $validator->validate($this->token(['sub' => 'u']))->reason);
    }

    // ── Replay ───────────────────────────────────────────────────────────

    public function testReplayDetectionRejectsSecondUse(): void
    {
        $validator = $this->validator(replayGuard: new InMemoryReplayGuard(new FrozenClock(self::NOW)));
        $token = $this->token(['sub' => 'u', 'jti' => 'jti-1']);

        self::assertTrue($validator->validate($token)->valid);
        self::assertSame(FailureReason::ReplayDetected, $validator->validate($token)->reason);
    }

    public function testNoReplayDetectionWhenGuardIsNull(): void
    {
        $token = $this->token(['sub' => 'u', 'jti' => 'jti-1']);

        self::assertTrue($this->hs256()->validate($token)->valid);
        self::assertTrue($this->hs256()->validate($token)->valid);
    }

    // ── Configuration (fail fast) ────────────────────────────────────────

    public function testRejectsEmptyKeyMap(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionCode(ConfigurationException::NO_SIGNING_KEYS);

        new JwtValidator([]);
    }

    public function testRejectsEmptyKey(): void
    {
        $this->expectExceptionCode(ConfigurationException::INVALID_SIGNING_KEY);

        new JwtValidator(['default' => '']);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * @param array<string, string> $keys
     */
    private function validator(
        array $keys = ['default' => Jwt::SECRET],
        JwtValidationPolicy $policy = new JwtValidationPolicy(allowedAlgorithms: ['HS256']),
        ?InMemoryReplayGuard $replayGuard = null,
    ): JwtValidator {
        return new JwtValidator($keys, $policy, $replayGuard, new FrozenClock(self::NOW));
    }

    private function hs256(): JwtValidator
    {
        return $this->validator();
    }

    /**
     * @param array<string, mixed> $claims exp defaults to one hour ahead
     */
    private function token(array $claims): BearerToken
    {
        return new BearerToken(Jwt::hmac($claims + ['exp' => self::NOW + 3600]));
    }

    // ── Boundaries and encodings (mutation-driven) ───────────────────────

    public function testExpirationBoundaryFollowsRfc7519(): void
    {
        // skew 30: valid while now < exp + 30
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 29]))->valid);
        self::assertSame(FailureReason::Expired, $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 30]))->reason);
        self::assertSame(FailureReason::Expired, $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 30.5]))->reason);
    }

    public function testNotBeforeBoundaryFollowsRfc7519(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 30]))->valid);
        self::assertSame(FailureReason::NotYetValid, $this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 30.5]))->reason);
    }

    public function testHmacKeyLengthBoundary(): void
    {
        $exact = str_repeat('k', 32);
        $short = str_repeat('k', 31);

        self::assertTrue($this->validator(['default' => $exact])->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $exact)))->valid);
        self::assertSame(FailureReason::InvalidSignature, $this->validator(['default' => $short])->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $short)))->reason);
    }

    public function testAsymmetricAlgorithmsRejectKeysThatAreNotPemPublicKeys(): void
    {
        $result = $this->validator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['RS256']))
            ->validate(new BearerToken(Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], Jwt::rsaKeyPair()['private'], 'RS256')));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('not a PEM public key', $result->detail);
    }

    public function testRsaAlgorithmsRejectEcKeys(): void
    {
        $result = $this->validator(['default' => Jwt::ecKeyPair('prime256v1')['public']], new JwtValidationPolicy(allowedAlgorithms: ['RS256']))
            ->validate(new BearerToken(Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], Jwt::rsaKeyPair()['private'], 'RS256')));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('need an RSA key', $result->detail);
    }

    public function testNonCanonicalSignatureEncodingIsRejected(): void
    {
        [$header, $payload, $signature] = explode('.', $this->token(['sub' => 'u'])->token);
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $twin = substr($signature, 0, -1) . $alphabet[strpos($alphabet, $signature[-1]) ^ 1]; // same bytes, spare bits set

        self::assertSame(base64_decode(strtr($signature, '-_', '+/')), base64_decode(strtr($twin, '-_', '+/')));
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken("{$header}.{$payload}.{$twin}"))->reason);
    }

    public function testClaimsMustBeAJsonObject(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], requireExpiration: false));
        $header = Jwt::b64('{"alg":"HS256","typ":"JWT"}');
        $sign = static fn(string $payload): string => "{$header}.{$payload}." . Jwt::b64(hash_hmac('sha256', "{$header}.{$payload}", Jwt::SECRET, true));

        self::assertTrue($validator->validate(new BearerToken($sign(Jwt::b64('{}'))))->valid);
        $list = $validator->validate(new BearerToken($sign(Jwt::b64('[]'))));
        self::assertSame(FailureReason::MalformedCredential, $list->reason);
        self::assertStringContainsString('payload', $list->detail);
    }

    /**
     * @param mixed $tokenId
     */
    #[DataProvider('invalidTokenIds')]
    public function testReplayProtectionRequiresAStringJti(mixed $tokenId): void
    {
        $validator = $this->validator(replayGuard: new InMemoryReplayGuard(new FrozenClock(self::NOW)));

        self::assertSame(FailureReason::MalformedCredential, $validator->validate($this->token(['sub' => 'u', 'jti' => $tokenId]))->reason);
    }

    /** @return iterable<string, array{mixed}> */
    public static function invalidTokenIds(): iterable
    {
        yield 'empty' => [''];
        yield 'number' => [123];
    }

    public function testReplayTtlCoversTheRemainingLifetimePlusSkew(): void
    {
        $guard = new class implements ReplayGuard {
            /** @var list<int> */
            public array $ttls = [];

            public function consume(string $jti, int $ttl): bool
            {
                $this->ttls[] = $ttl;

                return true;
            }
        };
        $relaxed = new JwtValidationPolicy(allowedAlgorithms: ['HS256'], requireExpiration: false);
        $validator = new JwtValidator(['default' => Jwt::SECRET], $relaxed, $guard, new FrozenClock(self::NOW));

        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'a', 'exp' => self::NOW + 100])));
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'b', 'exp' => self::NOW + 99.5])));
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'c'])));
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'd', 'exp' => self::NOW - 29.5])));

        self::assertSame([130, 130, 3600, 1], $guard->ttls);
    }
}
