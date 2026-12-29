<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Contract\RevocationList;
use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
use KaririCode\Authenticator\Core\Validator\ChainValidator;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\Jwt;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class RevocationCheckingValidatorTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    #[Test]
    #[Group('fail-closed')]
    public function revokedTokenIsRejected(): void
    {
        $result = $this->validator(revokedIds: ['jti-1'])->validate($this->token(['jti' => 'jti-1']));

        self::assertSame(FailureReason::Revoked, $result->reason);
        self::assertSame(8426, FailureReason::Revoked->errorCode());
    }

    #[Test]
    #[Group('fail-closed')]
    public function tokensIssuedBeforeASubjectCutOffAreRejected(): void
    {
        $validator = $this->validator(cutOffs: ['user-1' => self::NOW - 10]);

        self::assertSame(FailureReason::Revoked, $validator->validate($this->token(['jti' => 'a', 'iat' => self::NOW - 60]))->reason);
        self::assertTrue($validator->validate($this->token(['jti' => 'b', 'iat' => self::NOW]))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function revocationChecksNeedJtiAndIat(): void
    {
        $result = $this->validator()->validate($this->token(['jti' => null, 'iat' => null]));

        self::assertSame(FailureReason::MalformedCredential, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function failuresOfTheInnerValidatorPassThrough(): void
    {
        $forged = new BearerToken(Jwt::hmac(['sub' => 'u', 'exp' => self::NOW + 60], str_repeat('z', 64)));

        self::assertSame(FailureReason::InvalidSignature, $this->validator()->validate($forged)->reason);
    }

    #[Test]
    public function otherCredentialTypesAreNotChecked(): void
    {
        $chain = new RevocationCheckingValidator(
            new ChainValidator(ApiKeyValidator::fromPlaintext(['svc' => 'machine-key-123456']), $this->jwt()),
            $this->revocations(revokedIds: ['anything']),
        );

        self::assertTrue($chain->supports(new ApiKeyCredential('machine-key-123456')));
        self::assertTrue($chain->validate(new ApiKeyCredential('machine-key-123456'))->valid);
    }

    /**
     * @param list<string>       $revokedIds
     * @param array<string, int> $cutOffs
     */
    private function validator(array $revokedIds = [], array $cutOffs = []): RevocationCheckingValidator
    {
        return new RevocationCheckingValidator($this->jwt(), $this->revocations($revokedIds, $cutOffs));
    }

    private function jwt(): JwtValidator
    {
        return new JwtValidator(['default' => Jwt::SECRET], new JwtValidationPolicy(allowedAlgorithms: ['HS256']), clock: new FrozenClock(self::NOW));
    }

    /**
     * @param list<string>       $revokedIds
     * @param array<string, int> $cutOffs
     */
    private function revocations(array $revokedIds = [], array $cutOffs = []): RevocationList
    {
        return new class ($revokedIds, $cutOffs) implements RevocationList {
            /**
             * @param list<string>       $revokedIds
             * @param array<string, int> $cutOffs
             */
            public function __construct(private readonly array $revokedIds, private readonly array $cutOffs) {}

            public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool
            {
                return in_array($tokenId, $this->revokedIds, true) || $issuedAt < ($this->cutOffs[$subject] ?? PHP_INT_MIN);
            }
        };
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function token(array $claims): BearerToken
    {
        $claims += ['sub' => 'user-1', 'iat' => self::NOW, 'exp' => self::NOW + 300];

        return new BearerToken(Jwt::hmac(array_filter($claims, static fn(mixed $value): bool => $value !== null)));
    }
}
