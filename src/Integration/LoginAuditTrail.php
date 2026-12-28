<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Event\LoginFailed;
use KaririCode\Authenticator\Event\LoginSucceeded;
use KaririCode\Authenticator\Event\SecondFactorRequested;
use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use Psr\Log\LoggerInterface;

/**
 * Writes login events to a PSR-3 logger: the audit trail of logins.
 *
 * ARFA 1.3 P5 (Continuous Observability): structured records with stable
 * field names, for a log pipeline or a SIEM.
 *
 * Spec v4.3.3: final listener for {@see \KaririCode\Authenticator\Event\EventSink}.
 * Successes and second-factor requests are logged at info, failures at
 * warning; each record carries the event name, the account or subject, the
 * provider, the outcome, its AU code, the lock's end when there is one, and
 * the request context. No secret, token or exception message is written.
 * Other events are ignored.
 *
 * Preconditions: psr/log (suggested); a logger that does not throw, or the
 * sink discards its errors.
 *
 * Thread-safety: immutable; the logger carries the concurrency.
 *
 * Side effects: log writes.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Event\EventSink;
 * use KaririCode\Authenticator\Event\SecondFactorRequested;
 * use KaririCode\Authenticator\Integration\LoginAuditTrail;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 * use Psr\Log\AbstractLogger;
 *
 * $logger = new class extends AbstractLogger {
 *     public array $records = [];
 *     public function log($level, string|Stringable $message, array $context = []): void
 *     {
 *         $this->records[] = [$level, $context['event'], $context['subject']];
 *     }
 * };
 * $events = new EventSink((new LoginAuditTrail($logger))(...));
 *
 * $context = new AuthenticationContext(ipAddress: '203.0.113.9');
 * $events->emit(new SecondFactorRequested('u-42', 'password', $context));
 *
 * assert($logger->records === [['info', 'login.second_factor', 'u-42']]);
 * ```
 *
 * References: ADR-012; PSR-3; OWASP Logging Cheat Sheet (which events,
 * which data to exclude).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
 *
 * @api
 */
final readonly class LoginAuditTrail
{
    public function __construct(
        private LoggerInterface $logger,
    ) {}

    public function __invoke(object $event): void
    {
        if ($event instanceof LoginSucceeded) {
            $this->logger->info('login succeeded', [
                'event' => 'login.succeeded', 'subject' => $event->identity->subject, 'provider' => $event->provider,
                'level' => $event->level->name, ...self::context($event->context),
            ]);
        } elseif ($event instanceof LoginFailed) {
            $failure = $event->result->failure;
            $this->logger->warning('login failed', [
                'event' => 'login.failed', 'account' => $event->account, 'provider' => $event->provider,
                'status' => $event->result->status->name, 'code' => $failure?->getCode(),
                'locked_until' => $failure instanceof AccountLockedException ? $failure->lockedUntil?->format(\DATE_ATOM) : null,
                ...self::context($event->context),
            ]);
        } elseif ($event instanceof SecondFactorRequested) {
            $this->logger->info('second factor requested', [
                'event' => 'login.second_factor', 'subject' => $event->subject, 'provider' => $event->provider,
                ...self::context($event->context),
            ]);
        }
    }

    /**
     * @return array{ip: string, user_agent: string, request_id: string, tenant: string}
     */
    private static function context(AuthenticationContext $context): array
    {
        return ['ip' => $context->ipAddress, 'user_agent' => $context->userAgent, 'request_id' => $context->requestId, 'tenant' => $context->tenantId];
    }
}
