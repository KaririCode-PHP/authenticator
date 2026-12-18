<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Runtime;

/**
 * A login provider that failed instead of answering, such as an account store
 * that is down.
 *
 * ARFA 1.3 P5 (Continuous Observability): a fault of the server, not of the
 * caller (ADR-014).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The provider is `$provider`; its failure is the previous exception.
 * Family Runtime; code 8805 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $orchestrator->login(new Credentials('ana', $secret, provider: 'ldap'), $context);
 *     $result->failure; // LoginProviderFailedException 8805 when the directory is down;
 *                      // getPrevious() is its exception
 *
 * References: ADR-010, ADR-012, ADR-013, ADR-015; OWASP Authentication Cheat
 * Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class LoginProviderFailedException extends LoginFailedException implements Runtime
{
    public const int CODE = 8805;

    /** The login provider that rejected the credentials or failed (8801, 8805); a name from the request, so never in the message. */
    public private(set) string $provider = '';

    private function __construct(string $message, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, previous: $previous);
    }

    /** A provider that failed instead of answering, such as an account store that is down. */
    public static function unavailable(string $provider, \Throwable $previous): self
    {
        $failed = new self(message: 'The login provider failed', previous: $previous);
        $failed->provider = $provider;

        return $failed;
    }
}
