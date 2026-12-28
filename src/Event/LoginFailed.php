<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Event;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;

/**
 * A login attempt was refused: wrong credentials, a wrong code, a limit, a
 * lock or an unavailable provider.
 *
 * ARFA 1.3 P5 (Continuous Observability): an audit record of a failed
 * authentication.
 *
 * Spec v4.3.3: event (`final readonly`). `account` is the normalized
 * principal, the subject once the first factor passed, or empty when
 * neither is known; `result` tells the status and carries the exception
 * with its AU code. The exception's message may hold internal details: log
 * it, never send it to clients.
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Result\LoginResult;
 * use KaririCode\Authenticator\Enum\LoginStatus;
 * use KaririCode\Authenticator\Event\EventSink;
 * use KaririCode\Authenticator\Event\LoginFailed;
 * use KaririCode\Authenticator\Exception\AccountTemporarilyLockedException;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 *
 * $warned = [];
 * $events = new EventSink(function (object $event) use (&$warned): void {
 *     if ($event instanceof LoginFailed && $event->result->status === LoginStatus::AccountLocked) {
 *         $warned[] = $event->account;
 *     }
 * });
 *
 * $locked = AccountTemporarilyLockedException::until(new DateTimeImmutable('2027-01-04 10:00'));
 * $context = new AuthenticationContext(ipAddress: '203.0.113.9');
 * $result = LoginResult::accountLocked($locked);
 * $events->emit(new LoginFailed('ana@example.com', 'password', $result, $context));
 *
 * assert($warned === ['ana@example.com']);
 * ```
 *
 * References: ADR-012; OWASP Logging Cheat Sheet (authentication failures).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
 *
 * @api
 */
final readonly class LoginFailed
{
    public function __construct(
        public string $account,
        public string $provider,
        public LoginResult $result,
        public AuthenticationContext $context,
    ) {}
}
