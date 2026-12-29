<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A user entry of the Basic validator without a password hash.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never names the user; the user name is `$username`.
 * Family Configuration; code 8406 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\BasicValidator;
 * use KaririCode\Authenticator\Exception\InvalidUserEntryException;
 *
 * try {
 *     BasicValidator::fromHashMap(['ana' => ['roles' => ['admin']]]);
 * } catch (InvalidUserEntryException $refused) {
 *     assert($refused->getCode() === 8406);
 *     assert($refused->username === 'ana');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 7617.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7617
 *
 * @api
 */
final class InvalidUserEntryException extends ConfigurationException implements Configuration
{
    public const int CODE = 8406;

    /** The user name of the entry without a hash. */
    public private(set) string $username = '';

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function withoutHash(string $username): self
    {
        $invalid = new self('A user entry needs a password_hash() value under "hash"');
        $invalid->username = $username;

        return $invalid;
    }
}
