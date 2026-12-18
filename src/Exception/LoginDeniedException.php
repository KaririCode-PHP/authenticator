<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A login refused for wrong credentials or an unknown account.
 *
 * ARFA 1.3 P5 (Continuous Observability): an unknown account and a wrong
 * password share 8800 on purpose, so not even a careless caller can tell them
 * apart (CWE-204).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The login layer returns it inside a LoginResult; it is not thrown.
 * Family Unauthenticated; code 8800 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $orchestrator->login(new Credentials('ana@example.com', 'wrong'), $context);
 *     $result->failure; // LoginDeniedException 8800, also for an unknown account
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet (authentication responses).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages
 *
 * @api
 */
final class LoginDeniedException extends LoginFailedException implements Unauthenticated
{
    public const int CODE = 8800;

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    public static function invalidCredentials(): self
    {
        return new self('Login failed: invalid credentials');
    }
}
