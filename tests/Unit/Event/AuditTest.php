<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Event;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Event\EventSink;
use KaririCode\Authenticator\Event\LoginFailed;
use KaririCode\Authenticator\Event\LoginSucceeded;
use KaririCode\Authenticator\Event\SecondFactorRequested;
use KaririCode\Authenticator\Exception\AccountPermanentlyLockedException;
use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\Integration\LoginAuditTrail;
use KaririCode\Authenticator\Tests\Fixture\RecordingLogger;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;

final class AuditTest extends TestCase
{
    private const array CONTEXT = ['ip' => '203.0.113.7', 'user_agent' => 'Firefox', 'request_id' => 'req-1', 'tenant' => 't-1'];

    #[Test]
    public function sinkHandsEveryEventToTheListener(): void
    {
        $seen = [];
        $event = new \stdClass();

        (new EventSink(static function (object $received) use (&$seen): void {
            $seen[] = $received;
        }))->emit($event);

        self::assertSame([$event], $seen);
    }

    #[Test]
    public function listenerFailureNeverEscapes(): void
    {
        (new EventSink(static function (object $event): void {
            throw new \RuntimeException('the log disk is full');
        }))->emit(new \stdClass());

        $this->addToAssertionCount(1);
    }

    #[Test]
    public function successIsLoggedAtInfo(): void
    {
        $logger = new RecordingLogger();

        (new LoginAuditTrail($logger))(new LoginSucceeded(new Identity('u-1', AuthenticationScheme::Password), AuthenticationLevel::Mfa, 'mfa:totp', self::context()));

        self::assertSame([[LogLevel::INFO, 'login succeeded', ['event' => 'login.succeeded', 'subject' => 'u-1', 'provider' => 'mfa:totp', 'level' => 'Mfa', ...self::CONTEXT]]], $logger->records);
    }

    #[Test]
    public function failureIsLoggedAtWarningWithItsCodeAndNoMessage(): void
    {
        $logger = new RecordingLogger();

        (new LoginAuditTrail($logger))(new LoginFailed('ana@example.com', 'password', LoginResult::failed(LoginDeniedException::invalidCredentials()), self::context()));

        self::assertSame([[LogLevel::WARNING, 'login failed', [
            'event' => 'login.failed', 'account' => 'ana@example.com', 'provider' => 'password', 'status' => 'Failed',
            'code' => LoginDeniedException::CODE, 'locked_until' => null, ...self::CONTEXT,
        ]]], $logger->records);
    }

    #[Test]
    public function failureWithoutAnExceptionLogsNoCode(): void
    {
        $logger = new RecordingLogger();

        (new LoginAuditTrail($logger))(new LoginFailed('u-1', 'ldap', LoginResult::mfaRequired('kmc_x'), self::context()));

        self::assertNull($logger->records[0][2]['code']);
        self::assertSame('MfaRequired', $logger->records[0][2]['status']);
    }

    #[Test]
    public function lockRecordsWhenItEnds(): void
    {
        $logger = new RecordingLogger();
        $until = new \DateTimeImmutable('2027-01-01T10:00:00+00:00');

        (new LoginAuditTrail($logger))(new LoginFailed('ana@example.com', 'password', LoginResult::accountLocked(AccountTemporarilyLockedException::until($until)), self::context()));
        (new LoginAuditTrail($logger))(new LoginFailed('ana@example.com', 'password', LoginResult::accountLocked(AccountPermanentlyLockedException::untilUnlocked()), self::context()));

        self::assertSame('2027-01-01T10:00:00+00:00', $logger->records[0][2]['locked_until']);
        self::assertSame(AccountTemporarilyLockedException::CODE, $logger->records[0][2]['code']);
        self::assertNull($logger->records[1][2]['locked_until']);
    }

    #[Test]
    public function secondFactorRequestIsLoggedAtInfo(): void
    {
        $logger = new RecordingLogger();

        (new LoginAuditTrail($logger))(new SecondFactorRequested('u-1', 'password', self::context()));

        self::assertSame([[LogLevel::INFO, 'second factor requested', ['event' => 'login.second_factor', 'subject' => 'u-1', 'provider' => 'password', ...self::CONTEXT]]], $logger->records);
    }

    #[Test]
    public function otherEventsAreIgnored(): void
    {
        $logger = new RecordingLogger();

        (new LoginAuditTrail($logger))(new \stdClass());

        self::assertSame([], $logger->records);
    }

    private static function context(): AuthenticationContext
    {
        return new AuthenticationContext('203.0.113.7', 'Firefox', 'req-1', 't-1');
    }
}
