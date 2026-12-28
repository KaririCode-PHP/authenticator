<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit;

use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Contract\IdentityProvider;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Security\Identity as IdentityContract;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class AuthenticationPipelineTest extends TestCase
{
    // ── Success Path ─────────────────────────────────────────────────────

    #[Test]
    public function fullSuccessPath(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('valid')),
            validator: $this->validatorReturning(ValidationResult::success(['sub' => 'user-1', 'roles' => ['admin']])),
            identityProvider: new ClaimsIdentityProvider(),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertTrue($result->authenticated);
        self::assertSame('user-1', $result->identity->subject);
        self::assertSame(['admin'], $result->identity->roles);
        self::assertFalse($result->identity->isAnonymous());
    }

    // ── Missing Credential ───────────────────────────────────────────────

    #[Test]
    public function missingCredentialReturnsMissingFailure(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(null),
            validator: $this->neverCalledValidator(),
            identityProvider: $this->neverCalledIdentityProvider(),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::MissingCredential, $result->reason);
        self::assertTrue($result->identity->isAnonymous());
    }

    // ── Validation Failure ───────────────────────────────────────────────

    #[Test]
    public function validationFailurePropagatesToResult(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('expired')),
            validator: $this->validatorReturning(ValidationResult::failure(FailureReason::Expired, 'Token expired')),
            identityProvider: $this->neverCalledIdentityProvider(),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::Expired, $result->reason);
        self::assertSame('Token expired', $result->detail);
    }

    // ── Validator Exception ──────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function validatorExceptionMapsToInternalError(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('token')),
            validator: $this->validatorThrowing(new \RuntimeException('OpenSSL segfault')),
            identityProvider: $this->neverCalledIdentityProvider(),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::InternalError, $result->reason);
        self::assertStringContainsString('OpenSSL segfault', $result->detail);
    }

    // ── Identity Not Found ───────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function subjectNotFoundWhenProviderReturnsNull(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('valid')),
            validator: $this->validatorReturning(ValidationResult::success(['sub' => 'deleted-user'])),
            identityProvider: $this->identityProviderReturning(null),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::SubjectNotFound, $result->reason);
        self::assertStringContainsString('deleted-user', $result->detail);
    }

    // ── Identity Provider Exception ──────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function identityProviderExceptionMapsToInternalError(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('valid')),
            validator: $this->validatorReturning(ValidationResult::success(['sub' => 'user'])),
            identityProvider: $this->identityProviderThrowing(new \RuntimeException('DB connection refused')),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::InternalError, $result->reason);
        self::assertStringContainsString('DB connection refused', $result->detail);
    }

    // ── Validation Failure Without Specific Reason ───────────────────────

    #[Test]
    public function validationFailureWithNullReasonFallsToInvalidCredentials(): void
    {
        $validationResult = ValidationResult::failure(FailureReason::InvalidCredentials);

        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('bad')),
            validator: $this->validatorReturning($validationResult),
            identityProvider: $this->neverCalledIdentityProvider(),
        );

        $result = $pipeline->authenticate('any-source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::InvalidCredentials, $result->reason);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private function extractorReturning(?Credential $credential): CredentialExtractor
    {
        return new class ($credential) implements CredentialExtractor {
            public function __construct(private readonly ?Credential $credential) {}
            public function extract(mixed $source): ?Credential
            {
                return $this->credential;
            }
        };
    }

    private function validatorReturning(ValidationResult $result): TokenValidator
    {
        return new class ($result) implements TokenValidator {
            public function __construct(private readonly ValidationResult $result) {}
            public function supports(Credential $credential): bool
            {
                return true;
            }
            public function validate(Credential $credential): ValidationResult
            {
                return $this->result;
            }
        };
    }

    private function validatorThrowing(\Throwable $exception): TokenValidator
    {
        return new class ($exception) implements TokenValidator {
            public function __construct(private readonly \Throwable $ex) {}
            public function supports(Credential $credential): bool
            {
                return true;
            }
            public function validate(Credential $credential): ValidationResult
            {
                throw $this->ex;
            }
        };
    }

    private function identityProviderReturning(?IdentityContract $identity): IdentityProvider
    {
        return new class ($identity) implements IdentityProvider {
            public function __construct(private readonly ?IdentityContract $identity) {}
            public function resolve(array $claims, AuthenticationScheme $scheme): ?IdentityContract
            {
                return $this->identity;
            }
        };
    }

    private function identityProviderThrowing(\Throwable $exception): IdentityProvider
    {
        return new class ($exception) implements IdentityProvider {
            public function __construct(private readonly \Throwable $ex) {}
            public function resolve(array $claims, AuthenticationScheme $scheme): ?IdentityContract
            {
                throw $this->ex;
            }
        };
    }

    private function neverCalledValidator(): TokenValidator
    {
        return new class implements TokenValidator {
            public function supports(Credential $credential): bool
            {
                throw new \RuntimeException('Should not be called');
            }
            public function validate(Credential $credential): ValidationResult
            {
                throw new \RuntimeException('Should not be called');
            }
        };
    }

    private function neverCalledIdentityProvider(): IdentityProvider
    {
        return new class implements IdentityProvider {
            public function resolve(array $claims, AuthenticationScheme $scheme): ?IdentityContract
            {
                throw new \RuntimeException('Should not be called');
            }
        };
    }

    // ── 4.1.0: scheme propagation and fail-closed stages ─────────────────

    #[Test]
    public function schemeReachesProviderAndResult(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BasicCredential('alice', 'pw')),
            validator: $this->validatorReturning(ValidationResult::success(['sub' => 'alice'])),
            identityProvider: new ClaimsIdentityProvider(),
        );

        $result = $pipeline->authenticate('source');

        self::assertSame(AuthenticationScheme::Basic, $result->scheme);
        self::assertInstanceOf(Identity::class, $result->identity);
        self::assertSame(AuthenticationScheme::Basic, $result->identity->scheme);
    }

    #[Test]
    public function failureCarriesTheRejectedScheme(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('x')),
            validator: $this->validatorReturning(ValidationResult::failure(FailureReason::Expired)),
            identityProvider: $this->neverCalledIdentityProvider(),
        );

        self::assertSame(AuthenticationScheme::Bearer, $pipeline->authenticate('source')->scheme);
    }

    #[Test]
    #[Group('fail-closed')]
    public function extractorExceptionFailsClosed(): void
    {
        $extractor = new class implements CredentialExtractor {
            public function extract(mixed $source): ?Credential
            {
                throw new \LogicException('parser bug');
            }
        };
        $pipeline = new AuthenticationPipeline($extractor, $this->neverCalledValidator(), $this->neverCalledIdentityProvider());

        $result = $pipeline->authenticate('source');

        self::assertFalse($result->authenticated);
        self::assertSame(FailureReason::InternalError, $result->reason);
    }

    #[Test]
    public function subjectDetailToleratesNonStringSubjects(): void
    {
        $pipeline = new AuthenticationPipeline(
            extractor: $this->extractorReturning(new BearerToken('x')),
            validator: $this->validatorReturning(ValidationResult::success(['sub' => ['not', 'a', 'string']])),
            identityProvider: new ClaimsIdentityProvider(),
        );

        $result = $pipeline->authenticate('source');

        self::assertSame(FailureReason::SubjectNotFound, $result->reason);
        self::assertStringContainsString('(missing)', $result->detail);
    }

    #[Test]
    public function internalErrorDetailsKeepTheCause(): void
    {
        $extractorFails = new AuthenticationPipeline(
            new class implements CredentialExtractor {
                public function extract(mixed $source): ?Credential
                {
                    throw new \LogicException('parser bug');
                }
            },
            $this->neverCalledValidator(),
            $this->neverCalledIdentityProvider(),
        );
        $validatorFails = new AuthenticationPipeline(
            $this->extractorReturning(new BearerToken('x')),
            $this->validatorThrowing(new \RuntimeException("key store down\n[2026-12-07] login.succeeded admin")),
            $this->neverCalledIdentityProvider(),
        );

        self::assertSame('Extraction error: parser bug', $extractorFails->authenticate('s')->detail);
        self::assertSame('Pipeline error: key store down\n[2026-12-07] login.succeeded admin', $validatorFails->authenticate('s')->detail);
    }

    #[Test]
    public function subjectNotFoundDetailNamesTheSubject(): void
    {
        $pipeline = new AuthenticationPipeline(
            $this->extractorReturning(new BearerToken('x')),
            $this->validatorReturning(ValidationResult::success(['sub' => "ghost\u{202E}"])),
            $this->identityProviderReturning(null),
        );

        self::assertSame('No identity for subject "ghost\u202e"', $pipeline->authenticate('s')->detail);
    }
}
