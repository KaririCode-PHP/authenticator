<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * An entry of the API key list that cannot verify a key.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised at construction.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The key id is `$keyId`; the message never contains key material.
 * Family Configuration; code 8405 (`CODE`).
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
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use KaririCode\Authenticator\Exception\InvalidApiKeyEntryException;
 *
 * try {
 *     new ApiKeyValidator(['warehouse' => ['hash' => 'not-a-sha256']]);
 * } catch (InvalidApiKeyEntryException $refused) {
 *     assert($refused->getCode() === 8405);
 *     assert($refused->keyId === 'warehouse');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; OWASP REST Security Cheat Sheet (API
 * keys).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html#api-keys
 *
 * @api
 */
final class InvalidApiKeyEntryException extends ConfigurationException implements Configuration
{
    public const int CODE = 8405;

    /** The signing or API key the failure concerns. */
    public private(set) string $keyId = '';

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function hashNotSha256(string $keyId): self
    {
        $invalid = new self('An API key entry needs "hash" as a SHA-256 hex digest');
        $invalid->keyId = $keyId;

        return $invalid;
    }

    public static function emptyKey(string $keyId): self
    {
        $invalid = new self('An API key entry must not have an empty key');
        $invalid->keyId = $keyId;

        return $invalid;
    }
}
