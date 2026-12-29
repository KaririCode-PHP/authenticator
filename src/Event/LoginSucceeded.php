<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Event;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;

/**
 * A login finished: the subject is authenticated at the given level.
 *
 * ARFA 1.3 P5 (Continuous Observability): an audit record of a successful
 * authentication.
 *
 * Spec v4.3.3: event (`final readonly`), emitted once per finished login,
 * after the first factor when no second one is due, or after the second.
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
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Enum\AuthenticationLevel;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Event\EventSink;
 * use KaririCode\Authenticator\Event\LoginSucceeded;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 *
 * $identity = new Identity('u-42', AuthenticationScheme::Password);
 * $context = new AuthenticationContext(requestId: 'req-7');
 * $event = new LoginSucceeded($identity, AuthenticationLevel::Mfa, 'password', $context);
 *
 * $counted = [];
 * $events = new EventSink(function (LoginSucceeded $event) use (&$counted): void {
 *     $counted[] = 'login.succeeded.' . strtolower($event->level->name);
 * });
 * $events->emit($event);
 *
 * assert($counted === ['login.succeeded.mfa']);
 * ```
 *
 * References: ADR-012; OWASP Logging Cheat Sheet (authentication successes).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
 *
 * @api
 */
final readonly class LoginSucceeded
{
    public function __construct(
        public Identity $identity,
        public AuthenticationLevel $level,
        public string $provider,
        public AuthenticationContext $context,
    ) {}
}
