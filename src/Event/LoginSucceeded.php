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
 *     if ($event instanceof LoginSucceeded) {
 *         $metrics->increment('login.succeeded', ['level' => $event->level->name]);
 *     }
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
