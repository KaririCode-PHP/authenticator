<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use PHPUnit\Framework\TestCase;

final class AuthenticationExceptionTest extends TestCase
{
    public function testFactoryMissingCredential(): void
    {
        $ex = AuthenticationException::missingCredential();

        self::assertSame(FailureReason::MissingCredential, $ex->reason);
        self::assertSame(8410, $ex->getCode());
        self::assertSame(401, $ex->httpStatusCode());
        self::assertSame('Authentication required', $ex->clientMessage());
    }

    public function testFactoryExpired(): void
    {
        $ex = AuthenticationException::expired('Token exp=1700000000');

        self::assertSame(FailureReason::Expired, $ex->reason);
        self::assertStringContainsString('1700000000', $ex->getMessage());
        self::assertSame('Token has expired', $ex->clientMessage());
    }

    public function testFactoryInvalidSignature(): void
    {
        $ex = AuthenticationException::invalidSignature();

        self::assertSame(FailureReason::InvalidSignature, $ex->reason);
        self::assertSame('Authentication failed', $ex->clientMessage());
    }

    public function testFactoryReplayDetected(): void
    {
        $ex = AuthenticationException::replayDetected('jti-abc');

        self::assertSame(FailureReason::ReplayDetected, $ex->reason);
        self::assertStringContainsString('jti-abc', $ex->getMessage());
    }

    public function testFactoryUnsupportedAlgorithm(): void
    {
        $ex = AuthenticationException::unsupportedAlgorithm('none');

        self::assertSame(FailureReason::UnsupportedAlgorithm, $ex->reason);
        self::assertStringContainsString('none', $ex->getMessage());
    }

    public function testFactoryInvalidApiKey(): void
    {
        $ex = AuthenticationException::invalidApiKey();

        self::assertSame(FailureReason::InvalidApiKey, $ex->reason);
    }

    public function testFromReasonGeneric(): void
    {
        $ex = AuthenticationException::fromReason(FailureReason::SubjectNotFound, 'user-99');

        self::assertSame(FailureReason::SubjectNotFound, $ex->reason);
        self::assertStringContainsString('user-99', $ex->getMessage());
    }

    public function testPreviousExceptionChaining(): void
    {
        $cause = new \RuntimeException('DB down');
        $ex = new AuthenticationException(FailureReason::InternalError, 'Lookup failed', $cause);

        self::assertSame($cause, $ex->getPrevious());
        self::assertSame(8424, $ex->getCode());
        self::assertSame(503, $ex->httpStatusCode());
    }

    public function testClientMessageNeverRevealsInternalDetail(): void
    {
        $ex = new AuthenticationException(FailureReason::InvalidSignature, 'Key mismatch on kid=abc');

        // Internal detail is in getMessage()
        self::assertStringContainsString('kid=abc', $ex->getMessage());
        // Client message is generic
        self::assertSame('Authentication failed', $ex->clientMessage());
    }

    public function testBelongsToThePackageHierarchy(): void
    {
        self::assertInstanceOf(AuthenticatorException::class, AuthenticationException::invalidApiKey());
        self::assertInstanceOf(\RuntimeException::class, AuthenticationException::invalidApiKey());
    }

    public function testCodeComesFromTheReasonNotFromHttp(): void
    {
        foreach (FailureReason::cases() as $reason) {
            self::assertSame($reason->errorCode(), AuthenticationException::fromReason($reason)->getCode());
        }
    }
}
