<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A Basic realm that is not printable text without quotes or backslashes.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The message never repeats the rejected realm.
 * Family Configuration; code 8407 (`CODE`).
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
 * use KaririCode\Authenticator\Contract\Authenticator;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Exception\InvalidRealmException;
 * use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;
 * use Nyholm\Psr7\Factory\Psr17Factory;
 *
 * $anonymous = new class implements Authenticator {
 *     public function authenticate(mixed $source): AuthenticationResult
 *     {
 *         return AuthenticationResult::anonymous();
 *     }
 * };
 *
 * try {
 *     new HttpAuthenticationMiddleware($anonymous, new Psr17Factory(), realm: 'a"b');
 * } catch (InvalidRealmException $refused) {
 *     assert($refused->getCode() === 8407);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; RFC 9110 §11.5.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11.5
 *
 * @api
 */
final class InvalidRealmException extends ConfigurationException implements Configuration
{
    public const int CODE = 8407;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function unprintable(): self
    {
        return new self('The realm must be non-empty printable text without quotes or backslashes');
    }
}
