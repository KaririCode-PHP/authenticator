<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Contract\IdentityProvider;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Core\Extractor\MetadataCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Core\Validator\ChainValidator;
use KaririCode\Authenticator\Core\Validator\ClientCertValidator;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use KaririCode\Contract\Security\Identity as IdentityContract;
use KaririCode\Grpc\Core\Message\GrpcRequest;
use KaririCode\Grpc\Core\Message\Metadata;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Security gate (Spec V4.3 §24): every security path resolves to the safe
 * state. Each test reproduces a defect found in 4.0.0 (proved there with a
 * probe script on 2026-09-30) and cites the requirement it enforces.
 */
final class FailClosedTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    /** RFC 8725 §3.1, ASVS 5.0 9.1.2 — HS256 forged with the RSA public key. */
    #[Test]
    #[Group('fail-closed')]
    public function algorithmConfusionIsRejected(): void
    {
        $pair = Jwt::rsaKeyPair();
        $forged = Jwt::hmac(['sub' => 'attacker', 'exp' => self::NOW + 60], $pair['public']);
        $validator = $this->jwt(['default' => $pair['public']], ['RS256', 'HS256']);

        $result = $validator->validate(new BearerToken($forged));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::InvalidSignature, $result->reason);
    }

    /** RFC 7518 §3.2 — HMAC keys shorter than the hash output. */
    #[Test]
    #[Group('fail-closed')]
    public function shortHmacKeyIsRejected(): void
    {
        $key = 'short-secret-16b';
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], $key);

        self::assertFalse($this->jwt(['default' => $key], ['HS256'])->validate(new BearerToken($token))->valid);
    }

    /** RFC 7518 §3.3 — RSA keys below 2048 bits. */
    #[Test]
    #[Group('fail-closed')]
    public function weakRsaKeyIsRejected(): void
    {
        $pair = Jwt::rsaKeyPair(1024);
        $token = Jwt::asymmetric(['sub' => 'u', 'exp' => self::NOW + 60], $pair['private'], 'RS256');

        $result = $this->jwt(['default' => $pair['public']], ['RS256'])->validate(new BearerToken($token));

        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertStringContainsString('2048', $result->detail);
    }

    /** RFC 7515 §4.1.11 — unknown critical extensions invalidate the JWS. */
    #[Test]
    #[Group('fail-closed')]
    public function criticalHeaderIsRejected(): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: ['crit' => ['x-ext'], 'x-ext' => true]);

        self::assertSame(FailureReason::MalformedCredential, $this->jwt()->validate(new BearerToken($token))->reason);
    }

    /**
     * RFC 7519 §4.1.4, ASVS 5.0 9.2.1 — exp must be a NumericDate and is
     * required by default.
     *
     * @param array<string, mixed> $claims
     */
    #[DataProvider('invalidValidityWindows')]
    #[Test]
    #[Group('fail-closed')]
    public function malformedOrMissingExpirationIsRejected(array $claims): void
    {
        $token = Jwt::hmac($claims);

        self::assertSame(FailureReason::MalformedCredential, $this->jwt()->validate(new BearerToken($token))->reason);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidValidityWindows(): iterable
    {
        yield 'exp as text' => [['sub' => 'u', 'exp' => 'never']];
        yield 'exp as numeric string' => [['sub' => 'u', 'exp' => '1900000000']];
        yield 'exp missing' => [['sub' => 'u']];
        yield 'nbf as text' => [['sub' => 'u', 'exp' => self::NOW + 60, 'nbf' => 'now']];
    }

    /**
     * Attacker-controlled header parameters of the wrong type used to raise
     * a TypeError (HTTP 503); they are malformed credentials (401).
     *
     * @param array<string, mixed> $header
     */
    #[DataProvider('mistypedHeaders')]
    #[Test]
    #[Group('fail-closed')]
    public function mistypedHeaderParametersAreMalformed(array $header): void
    {
        $token = Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], header: $header);

        self::assertSame(FailureReason::MalformedCredential, $this->jwt()->validate(new BearerToken($token))->reason);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function mistypedHeaders(): iterable
    {
        yield 'numeric kid' => [['kid' => 123]];
        yield 'array kid' => [['kid' => ['a']]];
        yield 'array alg' => [['alg' => ['HS256']]];
    }

    /** The "none" algorithm can be neither configured nor accepted (ASVS 5.0 9.1.2). */
    #[Test]
    #[Group('fail-closed')]
    public function noneAlgorithmCannotBeConfigured(): void
    {
        $this->expectExceptionCode(UnsupportedSigningAlgorithmException::CODE);

        new JwtValidationPolicy(allowedAlgorithms: ['none']);
    }

    /** Spec V4.3 §8.3 — fingerprint pinning without a fingerprint fails closed. */
    #[Test]
    #[Group('fail-closed')]
    public function pinningRejectsCertificatesWithoutFingerprint(): void
    {
        $validator = new ClientCertValidator(allowedFingerprints: ['aa:bb:cc']);

        self::assertFalse($validator->validate(new ClientCertCredential('CN=anyone'))->valid);
    }

    /** Scheme-based policies ("mTLS only") need the scheme that was actually validated. */
    #[Test]
    public function identitySchemeIsTheValidatedCredentialScheme(): void
    {
        $token = Jwt::hmac(['sub' => 'jwt-user', 'exp' => self::NOW + 60]);
        $pipeline = new AuthenticationPipeline(
            new MetadataCredentialExtractor(trustCertificateMetadata: true),
            new ChainValidator($this->jwt(), new ClientCertValidator()),
            new ClaimsIdentityProvider(),
        );

        $jwtResult = $pipeline->authenticate($this->grpc(['authorization' => "Bearer {$token}"]));
        $certResult = $pipeline->authenticate($this->grpc(['x-validated-client-cert' => 'CN=svc']));

        self::assertSame(AuthenticationScheme::Bearer, $jwtResult->scheme);
        self::assertTrue($jwtResult->authenticated);
        self::assertSame(AuthenticationScheme::ClientCert, $certResult->scheme);
    }

    /** Client-controlled metadata never becomes a certificate unless explicitly trusted. */
    #[Test]
    #[Group('fail-closed')]
    public function certificateMetadataIsUntrustedByDefault(): void
    {
        $spoofed = $this->grpc(['x-validated-client-cert' => 'CN=admin', 'x-client-cert-dn' => 'CN=admin']);

        self::assertNull((new MetadataCredentialExtractor())->extract($spoofed));
    }

    /** A throwable in any stage yields InternalError, never an identity. */
    #[DataProvider('failingStages')]
    #[Test]
    #[Group('fail-closed')]
    public function stageExceptionsFailClosed(string $stage): void
    {
        $credential = new BearerToken('a.b.c');
        $pipeline = new AuthenticationPipeline(
            new class ($stage, $credential) implements CredentialExtractor {
                public function __construct(private readonly string $stage, private readonly Credential $credential) {}

                public function extract(mixed $source): ?Credential
                {
                    return $this->stage === 'extractor' ? throw new \RuntimeException('boom') : $this->credential;
                }
            },
            new class ($stage) implements TokenValidator {
                public function __construct(private readonly string $stage) {}

                public function supports(Credential $credential): bool
                {
                    return true;
                }

                public function validate(Credential $credential): ValidationResult
                {
                    return $this->stage === 'validator' ? throw new \TypeError('boom') : ValidationResult::success(['sub' => 'u']);
                }
            },
            new class ($stage) implements IdentityProvider {
                public function __construct(private readonly string $stage) {}

                public function resolve(array $claims, AuthenticationScheme $scheme): ?IdentityContract
                {
                    throw new \RuntimeException('boom');
                }
            },
        );

        $result = $pipeline->authenticate('source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::InternalError, $result->reason);
        self::assertTrue($result->identity->isAnonymous());
    }

    /** @return iterable<string, array{string}> */
    public static function failingStages(): iterable
    {
        yield 'extractor' => ['extractor'];
        yield 'validator' => ['validator'];
        yield 'identity provider' => ['provider'];
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * @param array<string, string> $keys
     * @param list<string>          $algorithms
     */
    private function jwt(array $keys = ['default' => Jwt::SECRET], array $algorithms = ['HS256']): JwtValidator
    {
        return new JwtValidator($keys, new JwtValidationPolicy(allowedAlgorithms: $algorithms), clock: new FrozenClock(self::NOW));
    }

    /**
     * @param array<string, string> $metadata
     */
    private function grpc(array $metadata): GrpcRequest
    {
        return new GrpcRequest('svc.Service', 'Call', metadata: new Metadata($metadata));
    }

    /** Tokens the issuer revoked are rejected even though their signature and exp are valid. */
    #[Test]
    #[Group('fail-closed')]
    public function revokedTokensAreRejected(): void
    {
        $validator = new \KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator(
            $this->jwt(),
            new class implements \KaririCode\Authenticator\Contract\RevocationList {
                public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool
                {
                    return true;
                }
            },
        );
        $token = Jwt::hmac(['sub' => 'u', 'jti' => 'j', 'iat' => self::NOW, 'exp' => self::NOW + 60]);

        self::assertSame(FailureReason::Revoked, $validator->validate(new BearerToken($token))->reason);
    }
}
