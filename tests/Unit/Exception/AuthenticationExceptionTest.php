<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\ExpiredCredentialException;
use KaririCode\Authenticator\Exception\InvalidApiKeyException;
use KaririCode\Authenticator\Exception\InvalidSignatureException;
use KaririCode\Authenticator\Exception\MissingCredentialException;
use KaririCode\Authenticator\Exception\ReplayDetectedException;
use KaririCode\Authenticator\Exception\UnsupportedTokenAlgorithmException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class AuthenticationExceptionTest extends TestCase
{
    #[Test]
    public function factoryMissingCredential(): void
    {
        $ex = MissingCredentialException::detected();

        self::assertSame(FailureReason::MissingCredential, $ex->reason);
        self::assertSame(8410, $ex->getCode());
        self::assertSame(401, $ex->httpStatusCode());
        self::assertSame('Authentication required', $ex->clientMessage());
    }

    #[Test]
    public function factoryExpired(): void
    {
        $ex = ExpiredCredentialException::detected('Token exp=1700000000');

        self::assertSame(FailureReason::Expired, $ex->reason);
        self::assertSame(['Token has expired', 'Token exp=1700000000'], [$ex->getMessage(), $ex->diagnostic]);
        self::assertSame('Token has expired', $ex->clientMessage());
    }

    #[Test]
    public function factoryInvalidSignature(): void
    {
        $ex = InvalidSignatureException::detected();

        self::assertSame(FailureReason::InvalidSignature, $ex->reason);
        self::assertSame('Authentication failed', $ex->clientMessage());
    }

    #[Test]
    public function factoryReplayDetected(): void
    {
        $ex = ReplayDetectedException::forToken('jti-abc');

        self::assertSame(FailureReason::ReplayDetected, $ex->reason);
        self::assertSame('jti-abc', $ex->tokenId);
        self::assertStringNotContainsString('jti-abc', $ex->getMessage());
    }

    #[Test]
    public function factoryUnsupportedAlgorithm(): void
    {
        $ex = UnsupportedTokenAlgorithmException::named('none');

        self::assertSame(FailureReason::UnsupportedAlgorithm, $ex->reason);
        self::assertSame('none', $ex->algorithm);
        self::assertSame(FailureReason::UnsupportedAlgorithm->clientMessage(), $ex->getMessage());
    }

    #[Test]
    public function factoryInvalidApiKey(): void
    {
        $ex = InvalidApiKeyException::detected();

        self::assertSame(FailureReason::InvalidApiKey, $ex->reason);
    }

    #[Test]
    public function forFailureKeepsTheDetailOutOfTheMessage(): void
    {
        $cause = new \RuntimeException('DB down');
        $ex = AuthenticationException::forFailure(FailureReason::SubjectNotFound, 'user-99', $cause);

        self::assertSame(FailureReason::SubjectNotFound, $ex->reason);
        self::assertSame([FailureReason::SubjectNotFound->clientMessage(), 'user-99', $cause], [$ex->getMessage(), $ex->diagnostic, $ex->getPrevious()]);
    }

    #[Test]
    public function theDeprecatedFactoryStillBuildsTheFailure(): void
    {
        $ex = AuthenticationException::forFailure(FailureReason::SubjectNotFound, 'user-99');

        self::assertSame([FailureReason::SubjectNotFound, 'user-99', null], [$ex->reason, $ex->diagnostic, $ex->getPrevious()]);
    }

    #[Test]
    public function previousExceptionChaining(): void
    {
        $cause = new \RuntimeException('DB down');
        $ex = AuthenticationException::forFailure(FailureReason::InternalError, 'Lookup failed', $cause);

        self::assertSame($cause, $ex->getPrevious());
        self::assertSame(8424, $ex->getCode());
        self::assertSame(503, $ex->httpStatusCode());
    }

    #[Test]
    public function clientMessageNeverRevealsInternalDetail(): void
    {
        $ex = AuthenticationException::forFailure(FailureReason::InvalidSignature, 'Key mismatch on kid=abc');

        // The internal detail is data for logs, never the message
        self::assertSame('Key mismatch on kid=abc', $ex->diagnostic);
        self::assertSame('Authentication failed', $ex->getMessage());
        self::assertSame('Authentication failed', $ex->clientMessage());
    }

    #[Test]
    public function belongsToThePackageHierarchy(): void
    {
        self::assertInstanceOf(AuthenticatorException::class, InvalidApiKeyException::detected());
        self::assertInstanceOf(\RuntimeException::class, InvalidApiKeyException::detected());
    }

    #[Test]
    public function codeComesFromTheReasonNotFromHttp(): void
    {
        foreach (FailureReason::cases() as $reason) {
            self::assertSame($reason->errorCode(), AuthenticationException::forFailure($reason)->getCode());
        }
    }
}
