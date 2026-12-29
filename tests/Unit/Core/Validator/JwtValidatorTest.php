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
use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
use KaririCode\Authenticator\Exception\NoSigningKeysException;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class JwtValidatorTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    // ── supports() ───────────────────────────────────────────────────────

    #[Test]
    public function printRRedactsTheKeysAndKeepsTheirIds(): void
    {
        $dump = print_r(new JwtValidator(['2026-a' => 'the-first-key', '2026-b' => 'the-second-key']), true);

        self::assertStringNotContainsString('the-first-key', $dump);
        self::assertStringNotContainsString('the-second-key', $dump);
        self::assertStringContainsString('[2026-a] => [REDACTED]', $dump);
        self::assertStringContainsString('[2026-b] => [REDACTED]', $dump);
    }

    #[Test]
    public function supportsJwtBearerToken(): void
    {
        self::assertTrue($this->hs256()->supports(new BearerToken('a.b.c')));
    }

    #[Test]
    public function doesNotSupportOpaqueBearerToken(): void
    {
        self::assertFalse($this->hs256()->supports(new BearerToken('opaque-token')));
    }

    #[Test]
    public function doesNotSupportOtherCredentialTypes(): void
    {
        self::assertFalse($this->hs256()->supports(new ApiKeyCredential('key')));
    }

    // ── Success paths ────────────────────────────────────────────────────

    #[Test]
    public function validHs256Token(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'user-1', 'iss' => 'test']));

        self::assertTrue($result->valid);
        self::assertSame('user-1', $result->claims['sub']);
        self::assertSame('test', $result->claims['iss']);
    }

    #[DataProvider('hmacAlgorithms')]
    #[Test]
    public function everyHmacVariantVerifies(string $alg): void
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
    #[Test]
    public function rsaTokenRoundTrip(string $alg): void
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

    #[Test]
    public function validTokenWithKidKeySelection(): void
    {
        $other = str_repeat('o', 40);
        $validator = $this->validator(['k1' => Jwt::SECRET, 'k2' => $other], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $other, header: ['kid' => 'k2']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    #[Test]
    public function fallsBackToDefaultKeyForUnknownKid(): void
    {
        $validator = $this->validator(['default' => Jwt::SECRET, 'k1' => str_repeat('x', 40)], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    /** Regression: reset() on the readonly key map threw an Error in 4.0. */
    #[Test]
    public function fallsBackToSingleKey(): void
    {
        $validator = $this->validator(['only' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown-kid']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsUnknownKidWithMultipleKeys(): void
    {
        $validator = $this->validator(['a' => Jwt::SECRET, 'b' => str_repeat('b', 40)], new JwtValidationPolicy(allowedAlgorithms: ['HS256']));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['kid' => 'unknown-kid']);

        self::assertSame(FailureReason::UnknownKeyId, $validator->validate(new BearerToken($token))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function keysNamedInTheHeaderAreIgnored(): void
    {
        $attackerSecret = str_repeat('e', 32);
        $token = Jwt::hmac(['sub' => 'admin', 'exp' => self::NOW + 60], $attackerSecret, header: [
            'jwk' => ['kty' => 'oct', 'k' => Jwt::b64($attackerSecret)],
            'jku' => 'https://attacker.example/jwks.json',
            'x5u' => 'https://attacker.example/cert.pem',
        ]);

        self::assertSame(FailureReason::InvalidSignature, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectedHeaderValuesAreNotRepeated(): void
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

    #[Test]
    #[Group('fail-closed')]
    public function malformedTokenWrongSegmentCount(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken('a.b'))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function malformedTokenInvalidBase64Header(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken('!!!.eyJ9.sig'))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function malformedTokenMissingAlgInHeader(): void
    {
        $token = Jwt::raw(['typ' => 'JWT'], ['sub' => 'u']);

        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsHeaderThatIsAJsonList(): void
    {
        $token = Jwt::b64('["HS256"]') . '.' . Jwt::b64('{}') . '.c2ln';

        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsPaddedOrNonCanonicalBase64Url(): void
    {
        [$header, $payload, $signature] = explode('.', $this->token(['sub' => 'u'])->token);

        $padded = new BearerToken("{$header}.{$payload}.{$signature}=");
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate($padded)->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function validateNonBearerReturnsMalformed(): void
    {
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new ApiKeyCredential('key'))->reason);
    }

    // ── Algorithm allowlist ──────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function rejectsNoneAlgorithm(): void
    {
        $token = Jwt::raw(['alg' => 'none'], ['sub' => 'admin', 'exp' => self::NOW + 60], '');
        $token = rtrim($token, '.') . '.';

        self::assertFalse($this->hs256()->validate(new BearerToken($token))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsAlgorithmNotInAllowlist(): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], alg: 'HS512');

        self::assertSame(FailureReason::UnsupportedAlgorithm, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    // ── Signature ────────────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function rejectsInvalidSignature(): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], str_repeat('w', 40));

        self::assertSame(FailureReason::InvalidSignature, $this->hs256()->validate(new BearerToken($token))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsTamperedPayload(): void
    {
        [$header, , $signature] = explode('.', $this->token(['sub' => 'user'])->token);
        $forged = Jwt::b64((string) json_encode(['sub' => 'admin', 'exp' => self::NOW + 60]));

        $result = $this->hs256()->validate(new BearerToken("{$header}.{$forged}.{$signature}"));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
    }

    // ── Temporal claims ──────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function rejectsExpiredToken(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 100]));

        self::assertSame(FailureReason::Expired, $result->reason);
    }

    #[Test]
    public function acceptsTokenWithinClockSkew(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 20]))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsNotYetValidToken(): void
    {
        $result = $this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 100]));

        self::assertSame(FailureReason::NotYetValid, $result->reason);
    }

    #[Test]
    public function acceptsFloatNumericDates(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW + 60.5]))->valid);
    }

    #[Test]
    public function expirationIsOptionalWhenPolicyAllowsIt(): void
    {
        $validator = $this->validator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256'], requireExpiration: false));
        $token = Jwt::hmac(['sub' => 'u']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    // ── Issuer / audience / type ─────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function rejectsWrongIssuer(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], issuer: 'auth.example.com'));

        self::assertSame(FailureReason::InvalidIssuer, $validator->validate($this->token(['sub' => 'u', 'iss' => 'evil.com']))->reason);
    }

    #[Test]
    public function acceptsCorrectIssuer(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], issuer: 'auth.example.com'));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'iss' => 'auth.example.com']))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsWrongAudience(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['my-api']));

        self::assertSame(FailureReason::InvalidAudience, $validator->validate($this->token(['sub' => 'u', 'aud' => 'other-api']))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rejectsMissingAudienceWhenRequired(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['my-api']));

        self::assertSame(FailureReason::InvalidAudience, $validator->validate($this->token(['sub' => 'u']))->reason);
    }

    #[Test]
    public function acceptsAudienceInArrayClaim(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['api-b']));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'aud' => ['api-a', 'api-b']]))->valid);
    }

    #[Test]
    public function acceptsAnyAudienceFromTheAllowlist(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['api-a', 'api-b']));

        self::assertTrue($validator->validate($this->token(['sub' => 'u', 'aud' => 'api-a']))->valid);
    }

    #[Test]
    public function explicitTypingAcceptsMatchingTyp(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'));
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['typ' => 'application/AT+JWT']);

        self::assertTrue($validator->validate(new BearerToken($token))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function explicitTypingRejectsOtherTyp(): void
    {
        $validator = $this->validator(policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'));

        self::assertSame(FailureReason::InvalidTokenType, $validator->validate($this->token(['sub' => 'u']))->reason);
    }

    // ── Replay ───────────────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function replayDetectionRejectsSecondUse(): void
    {
        $validator = $this->validator(replayGuard: new InMemoryReplayGuard(new FrozenClock(self::NOW)));
        $token = $this->token(['sub' => 'u', 'jti' => 'jti-1']);

        self::assertTrue($validator->validate($token)->valid);
        self::assertSame(FailureReason::ReplayDetected, $validator->validate($token)->reason);
    }

    #[Test]
    public function noReplayDetectionWhenGuardIsNull(): void
    {
        $token = $this->token(['sub' => 'u', 'jti' => 'jti-1']);

        self::assertTrue($this->hs256()->validate($token)->valid);
        self::assertTrue($this->hs256()->validate($token)->valid);
    }

    // ── Configuration (fail fast) ────────────────────────────────────────

    #[Test]
    public function rejectsEmptyKeyMap(): void
    {
        $this->expectException(NoSigningKeysException::class);
        $this->expectExceptionCode(NoSigningKeysException::CODE);

        new JwtValidator([]);
    }

    #[Test]
    public function rejectsEmptyKey(): void
    {
        $this->expectExceptionCode(InvalidSigningKeyException::CODE);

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

    #[Test]
    public function expirationBoundaryFollowsRfc7519(): void
    {
        // skew 30: valid while now < exp + 30
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 29]))->valid);
        self::assertSame(FailureReason::Expired, $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 30]))->reason);
        self::assertSame(FailureReason::Expired, $this->hs256()->validate($this->token(['sub' => 'u', 'exp' => self::NOW - 30.5]))->reason);
    }

    #[Test]
    public function notBeforeBoundaryFollowsRfc7519(): void
    {
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 30]))->valid);
        self::assertSame(FailureReason::NotYetValid, $this->hs256()->validate($this->token(['sub' => 'u', 'nbf' => self::NOW + 30.5]))->reason);
    }

    #[Test]
    public function hmacKeyLengthBoundary(): void
    {
        $exact = str_repeat('k', 32);
        $short = str_repeat('k', 31);

        self::assertTrue($this->validator(['default' => $exact])->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $exact)))->valid);
        self::assertSame(FailureReason::InvalidSignature, $this->validator(['default' => $short])->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $short)))->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function asymmetricAlgorithmsRejectKeysThatAreNotPemPublicKeys(): void
    {
        $result = $this->validator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['RS256']))
            ->validate(new BearerToken(Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], Jwt::rsaKeyPair()['private'], 'RS256')));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('not a PEM public key', $result->detail);
    }

    #[Test]
    #[Group('fail-closed')]
    public function rsaAlgorithmsRejectEcKeys(): void
    {
        $result = $this->validator(['default' => Jwt::ecKeyPair('prime256v1')['public']], new JwtValidationPolicy(allowedAlgorithms: ['RS256']))
            ->validate(new BearerToken(Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], Jwt::rsaKeyPair()['private'], 'RS256')));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('need an RSA key', $result->detail);
    }

    #[Test]
    #[Group('fail-closed')]
    public function nonCanonicalSignatureEncodingIsRejected(): void
    {
        [$header, $payload, $signature] = explode('.', $this->token(['sub' => 'u'])->token);
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $twin = substr($signature, 0, -1) . $alphabet[strpos($alphabet, $signature[-1]) ^ 1]; // same bytes, spare bits set

        self::assertSame(base64_decode(strtr($signature, '-_', '+/')), base64_decode(strtr($twin, '-_', '+/')));
        self::assertSame(FailureReason::MalformedCredential, $this->hs256()->validate(new BearerToken("{$header}.{$payload}.{$twin}"))->reason);
    }

    #[Test]
    public function claimsMustBeAJsonObject(): void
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
    #[Test]
    #[Group('fail-closed')]
    public function replayProtectionRequiresAStringJti(mixed $tokenId): void
    {
        $validator = $this->validator(replayGuard: new InMemoryReplayGuard(new FrozenClock(self::NOW)));

        self::assertSame(FailureReason::MalformedCredential, $validator->validate($this->token(['sub' => 'u', 'jti' => $tokenId]))->reason);
    }

    /** @return iterable<string, array{mixed}> */
    public static function invalidTokenIds(): iterable
    {
        yield 'empty' => [''];
        yield 'number' => [123];
        yield 'null' => [null];
    }

    /** ADR-005, ADR-016: a token without a jti cannot be told from its replay. */
    #[Test]
    #[Group('fail-closed')]
    public function replayProtectionRefusesATokenWithoutAJti(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(self::NOW));

        $result = $this->validator(replayGuard: $guard)->validate($this->token(['sub' => 'u']));

        self::assertSame([FailureReason::MalformedCredential, 0], [$result->reason, $guard->size()]);
        self::assertTrue($this->hs256()->validate($this->token(['sub' => 'u']))->valid, 'the jti is only needed by the guard');
    }

    #[Test]
    public function replayTtlCoversTheRemainingLifetimePlusSkew(): void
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
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'b', 'exp' => self::NOW + 99.25])));
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'c'])));
        $validator->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'jti' => 'd', 'exp' => self::NOW - 29.5])));

        self::assertSame([130, 130, 3600, 1], $guard->ttls);
    }

    /** An exp beyond the integers must not shorten the memory of the guard. */
    #[Test]
    #[Group('fail-closed')]
    public function aTokenWithAnExtremeExpirationIsUsedOnce(): void
    {
        foreach (['1e300', '1e400', '9223372036854775807'] as $expiration) {
            $clock = new SteppingClock(self::NOW);
            $validator = new JwtValidator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']), new InMemoryReplayGuard($clock), $clock);
            $input = Jwt::b64('{"alg":"HS256","typ":"JWT"}') . '.' . Jwt::b64('{"sub":"u","jti":"extreme","exp":' . $expiration . '}');
            $token = new BearerToken($input . '.' . Jwt::b64(hash_hmac('sha256', $input, Jwt::SECRET, true)));

            self::assertTrue($validator->validate($token)->valid);
            $clock->advance(365 * 86400);
            self::assertSame(FailureReason::ReplayDetected, $validator->validate($token)->reason, "exp {$expiration}");
        }
    }

    // ── Keys and the order of the checks ─────────────────────────────────

    /** RFC 8725 §3.1: OpenSSL reads a key from a file:// path, so the text of the path is no secret, also while the file is missing. */
    #[Test]
    #[Group('fail-closed')]
    public function thePathOfAKeyFileIsNeverAnHmacSecret(): void
    {
        $pair = Jwt::rsaKeyPair();
        $file = (string) tempnam(sys_get_temp_dir(), 'kariricode-public-key');
        file_put_contents($file, $pair['public']);

        try {
            $validator = $this->validator(['default' => 'file://' . $file], new JwtValidationPolicy(allowedAlgorithms: ['RS256', 'HS256']));
            $claims = ['sub' => 'admin', 'exp' => self::NOW + 60];
            $genuine = $validator->validate(new BearerToken(Jwt::asymmetric($claims, $pair['private'], 'RS256')));
            $forged = [$validator->validate(new BearerToken(Jwt::hmac($claims, 'file://' . $file)))];
        } finally {
            unlink($file);
        }

        $forged[] = $validator->validate(new BearerToken(Jwt::hmac($claims, 'file://' . $file)));
        self::assertTrue($genuine->valid);
        foreach ($forged as $result) {
            self::assertSame([FailureReason::InvalidSignature, 'Key rejected for HS256: neither PEM text nor a file:// path is an HMAC secret (RFC 8725 §3.1)'], [$result->reason, $result->detail]);
        }
    }

    /** ADR-017: a key is a path when it starts with file://, relative ones too, and PEM text also when a comment stands before it. */
    #[Test]
    #[Group('fail-closed')]
    public function onlyTheStartOfAKeyTellsAPathFromASecret(): void
    {
        $refused = ['file://keys/public-key-of-the-issuer.pem', "Key of the issuer\n" . Jwt::rsaKeyPair()['public']];
        $secret = 'a secret with file:// after its start';

        $verdicts = array_map(
            fn(string $key): bool => $this->validator(['default' => $key], new JwtValidationPolicy(allowedAlgorithms: ['HS256']))
                ->validate(new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $key)))->valid,
            [...$refused, $secret],
        );

        self::assertSame([false, false, true], $verdicts);
    }

    /** RFC 7518 §3.3: a verification key below 2048 bits is refused. */
    #[Test]
    #[Group('fail-closed')]
    public function aWeakRsaVerificationKeyIsRefused(): void
    {
        $pair = Jwt::rsaKeyPair(1024);
        $token = Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $pair['private'], 'RS256');

        $result = $this->validator(['default' => $pair['public']], new JwtValidationPolicy(allowedAlgorithms: ['RS256']))->validate(new BearerToken($token));

        self::assertSame([FailureReason::InvalidSignature, 'Key rejected for RS256: RSA keys need at least 2048 bits (RFC 7518 §3.3) (RFC 8725 §3.1)'], [$result->reason, $result->detail]);
    }

    /** RFC 7518 §3.4: an ES256 token is never checked with an RSA key. */
    #[Test]
    #[Group('fail-closed')]
    public function anRsaKeyCannotVerifyAnEcdsaToken(): void
    {
        $rsa = Jwt::rsaKeyPair();
        $ec = Jwt::ecKeyPair('prime256v1');
        $token = Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $ec['private'], 'ES256');

        $result = $this->validator(['default' => $rsa['public']], new JwtValidationPolicy(allowedAlgorithms: ['ES256']))->validate(new BearerToken($token));

        self::assertSame([FailureReason::InvalidSignature, 'Key rejected for ES256: ES256 needs an EC key on curve prime256v1 (RFC 7518 §3.4) (RFC 8725 §3.1)'], [$result->reason, $result->detail]);
    }

    /**
     * The time checks come first, then the issuer and the audience, and the
     * jti is consumed last, so a token refused for another reason never
     * spends its jti.
     *
     * @param array<string, mixed> $claims
     */
    #[DataProvider('tokensThatBreakTwoRules')]
    #[Test]
    #[Group('fail-closed')]
    public function theFirstRuleATokenBreaksIsTheOneReported(array $claims, FailureReason $reason): void
    {
        $guard = new class implements ReplayGuard {
            /** @var list<string> */
            public array $consumed = [];

            public function consume(string $jti, int $ttl): bool
            {
                $this->consumed[] = $jti;

                return true;
            }
        };
        $policy = new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['my-api']);
        $validator = new JwtValidator(['default' => Jwt::SECRET], $policy, $guard, new FrozenClock(self::NOW));

        $result = $validator->validate(new BearerToken(Jwt::hmac($claims)));

        self::assertSame([$reason, []], [$result->reason, $guard->consumed]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, FailureReason}>
     */
    public static function tokensThatBreakTwoRules(): iterable
    {
        yield 'expired and not yet valid' => [['sub' => 'u', 'jti' => 'a', 'aud' => 'my-api', 'exp' => self::NOW - 60, 'nbf' => self::NOW + 600], FailureReason::Expired];
        yield 'not yet valid, other audience' => [['sub' => 'u', 'jti' => 'b', 'aud' => 'other', 'exp' => self::NOW + 900, 'nbf' => self::NOW + 600], FailureReason::NotYetValid];
        yield 'other audience' => [['sub' => 'u', 'jti' => 'c', 'aud' => 'other', 'exp' => self::NOW + 60], FailureReason::InvalidAudience];
    }
}
