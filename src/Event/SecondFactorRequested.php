<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Event;

use KaririCode\Authenticator\ValueObject\AuthenticationContext;

/**
 * The first factor passed and the login now waits on a second one.
 *
 * ARFA 1.3 P5 (Continuous Observability): an audit record of a login in
 * progress.
 *
 * Spec v4.3.3: event (`final readonly`). The challenge token itself is not
 * part of the event, so no listener can leak it.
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
 * use KaririCode\Authenticator\Event\EventSink;
 * use KaririCode\Authenticator\Event\SecondFactorRequested;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 *
 * $waiting = [];
 * $events = new EventSink(function (SecondFactorRequested $event) use (&$waiting): void {
 *     $waiting[$event->subject] = $event->provider;
 * });
 *
 * $events->emit(new SecondFactorRequested('u-42', 'password', new AuthenticationContext()));
 *
 * assert($waiting === ['u-42' => 'password']);
 * ```
 *
 * References: ADR-012; OWASP Logging Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
 *
 * @api
 */
final readonly class SecondFactorRequested
{
    public function __construct(
        public string $subject,
        public string $provider,
        public AuthenticationContext $context,
    ) {}
}
