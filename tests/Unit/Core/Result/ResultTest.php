<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Result;

use KaririCode\Authenticator\Core\Identity\AnonymousIdentity;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ResultTest extends TestCase
{
    // ── ValidationResult ─────────────────────────────────────────────────

    #[Test]
    public function validationSuccess(): void
    {
        $result = ValidationResult::success(['sub' => 'user-1', 'iss' => 'test']);

        self::assertTrue($result->valid);
        self::assertSame('user-1', $result->claims['sub']);
        self::assertNull($result->reason);
        self::assertSame('', $result->detail);
    }

    #[Test]
    public function validationFailure(): void
    {
        $result = ValidationResult::failure(FailureReason::Expired, 'Token expired at 1000');

        self::assertFalse($result->valid);
        self::assertSame([], $result->claims);
        self::assertSame(FailureReason::Expired, $result->reason);
        self::assertSame('Token expired at 1000', $result->detail);
    }

    #[Test]
    public function validationFailureWithoutDetail(): void
    {
        $result = ValidationResult::failure(FailureReason::InvalidSignature);

        self::assertSame('', $result->detail);
    }

    // ── AuthenticationResult ─────────────────────────────────────────────

    #[Test]
    public function authenticationSuccess(): void
    {
        $identity = new Identity('user-1', AuthenticationScheme::Bearer);
        $result = AuthenticationResult::success($identity);

        self::assertTrue($result->authenticated);
        self::assertSame($identity, $result->identity);
        self::assertNull($result->reason);
        self::assertSame('', $result->detail);
    }

    #[Test]
    public function authenticationFailure(): void
    {
        $result = AuthenticationResult::failure(FailureReason::InvalidSignature, 'Bad sig');

        self::assertFalse($result->authenticated);
        self::assertInstanceOf(AnonymousIdentity::class, $result->identity);
        self::assertTrue($result->identity->isAnonymous());
        self::assertSame(FailureReason::InvalidSignature, $result->reason);
        self::assertSame('Bad sig', $result->detail);
    }

    #[Test]
    public function authenticationAnonymous(): void
    {
        $result = AuthenticationResult::anonymous();

        self::assertFalse($result->authenticated);
        self::assertInstanceOf(AnonymousIdentity::class, $result->identity);
        self::assertNull($result->reason);
    }

    // ── Scheme and requireIdentity() ─────────────────────────────────────

    #[Test]
    public function resultsRecordTheCredentialScheme(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Basic);

        self::assertSame(AuthenticationScheme::Basic, AuthenticationResult::success($identity, AuthenticationScheme::Basic)->scheme);
        self::assertSame(
            AuthenticationScheme::Bearer,
            AuthenticationResult::failure(FailureReason::Expired, '', AuthenticationScheme::Bearer)->scheme,
        );
        self::assertNull(AuthenticationResult::failure(FailureReason::MissingCredential)->scheme);
    }

    #[Test]
    public function requireIdentityReturnsTheAuthenticatedIdentity(): void
    {
        $identity = new Identity('u', AuthenticationScheme::Bearer);

        self::assertSame($identity, AuthenticationResult::success($identity)->requireIdentity());
    }

    #[Test]
    public function requireIdentityThrowsWithTheFailureCode(): void
    {
        try {
            AuthenticationResult::failure(FailureReason::Expired, 'exp=1')->requireIdentity();
            self::fail('Expected AuthenticationException');
        } catch (AuthenticationException $e) {
            self::assertSame(FailureReason::Expired, $e->reason);
            self::assertSame(8413, $e->getCode());
            self::assertSame(['Token has expired', 'exp=1'], [$e->getMessage(), $e->diagnostic]);
        }
    }

    #[Test]
    public function anonymousResultIsNotAuthenticated(): void
    {
        $this->expectExceptionCode(8410);

        AuthenticationResult::anonymous()->requireIdentity();
    }
}
