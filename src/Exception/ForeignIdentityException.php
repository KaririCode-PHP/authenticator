<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A social login provider that answered with the identity of another
 * provider.
 *
 * ARFA 1.3 P5 (Continuous Observability): an identity must name the provider
 * that returned it, or an account linked through one provider could be
 * taken through another. A provider that breaks this is a defect of its code
 * or its configuration, not a failed login, so the family is Configuration
 * (ADR-014).
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The provider that answered is `$provider`, never part of the message.
 * Family Configuration; code 8801 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $result = $social->complete($pending, $code, $state);
 *     $result->failure; // ForeignIdentityException 8801 when the 'github' provider
 *                      // answers with an identity of another provider
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 9700 §4.4.2 (mix-up attacks).
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2
 *
 * @api
 */
final class ForeignIdentityException extends LoginFailedException implements Configuration
{
    public const int CODE = 8801;

    /** The login provider that answered with a foreign identity; a name from the component, kept out of the message. */
    public private(set) string $provider = '';

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function returnedBy(string $provider): self
    {
        $foreign = new self('The login provider answered with the identity of another provider');
        $foreign->provider = $provider;

        return $foreign;
    }
}
