<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A login provider that was asked for and is not registered.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the providers are fixed when
 * the orchestrator is built.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The provider name comes from the request, so it is `$provider` and never
 * part of the message.
 * Family Configuration; code 8880 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $orchestrator->login(new Credentials('ana@example.com', $secret, provider: 'ldap'), $context);
 *     $result->failure; // ProviderNotRegisteredException 8880 when no 'ldap' provider is registered
 *
 * References: ADR-012, ADR-014, ADR-015; OWASP Authentication Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final class ProviderNotRegisteredException extends ConfigurationException implements Configuration
{
    public const int CODE = 8880;

    /** The login or MFA provider the failure concerns. */
    public private(set) string $provider = '';

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function named(string $provider): self
    {
        $missing = new self('The requested login provider is not registered');
        $missing->provider = $provider;

        return $missing;
    }
}
