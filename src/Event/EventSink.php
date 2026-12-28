<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Event;

/**
 * Hands login events to the application's listener: an audit logger, a
 * PSR-14 dispatcher, a metrics counter.
 *
 * ARFA 1.3 P5 (Continuous Observability): the hook through which logins are
 * audited and measured.
 *
 * Spec v4.3.3: final class around one \Closure. A listener that throws never
 * changes the outcome of a login: the error is discarded, as the
 * verification layer's observers are. A listener that must not lose records
 * buffers them or fails over on its own.
 *
 * Preconditions: the listener accepts any object and ignores events it does
 * not know.
 *
 * Thread-safety: immutable; the listener must allow concurrent calls when
 * shared.
 *
 * Side effects: whatever the listener does.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Event\EventSink;
 * use KaririCode\Authenticator\Event\SecondFactorRequested;
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 *
 * $seen = [];
 * $events = new EventSink(function (object $event) use (&$seen): void {
 *     $seen[] = $event::class;
 *     throw new RuntimeException('metrics server down');
 * });
 *
 * // a failing listener never breaks the login
 * $events->emit(new SecondFactorRequested('u-42', 'password', new AuthenticationContext()));
 *
 * assert($seen === [SecondFactorRequested::class]);
 * ```
 *
 * References: ADR-012; PSR-14 (event dispatcher); OWASP Logging Cheat Sheet.
 *
 * @see https://www.php-fig.org/psr/psr-14/
 *
 * @api
 */
final readonly class EventSink
{
    public function __construct(
        private \Closure $listener,
    ) {}

    public function emit(object $event): void
    {
        try {
            ($this->listener)($event);
        } catch (\Throwable) {
            // A listener failure never changes the outcome of a login.
        }
    }
}
