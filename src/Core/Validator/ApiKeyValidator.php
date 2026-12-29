<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\InvalidApiKeyEntryException;

/**
 * Checks API keys against stored SHA-256 digests; supports rotation.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): one validator in a chain.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Only digests are kept
 * in memory, so dumps and logs never contain plaintext keys. Every entry
 * is compared with hash_equals() and the scan never stops early, so the
 * response time does not depend on which key matched. Several keys may be
 * active at once, which is how rotation works. The key ID becomes `sub`.
 *
 * SHA-256 without salt is adequate only for high-entropy, machine-
 * generated keys (≥ 128 bits); never use this validator for passwords.
 *
 * Preconditions: keys are high-entropy, machine-generated secrets (≥ 128
 * bits), never passwords.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 *
 * $validator = new ApiKeyValidator([
 *     'billing-2026' => ['hash' => hash('sha256', 'sk_test_orders_1'), 'roles' => ['billing']],
 * ]);
 *
 * $result = $validator->validate(new ApiKeyCredential('sk_test_orders_1'));
 *
 * assert($result->claims['sub'] === 'billing-2026' && $result->claims['roles'] === ['billing']);
 * ```
 *
 * References: ADR-002; OWASP REST Security Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html#api-keys
 *
 * @api
 */
final readonly class ApiKeyValidator implements TokenValidator
{
    /**
     * PHP turns numeric-string keys into integers, hence array-key; the
     * key ID is cast back to string when it becomes `sub`.
     *
     * @var array<array-key, array{hash: string, roles: list<string>, scopes: list<string>}>
     */
    private array $keyStore;

    /**
     * @param array<array-key, array{hash?: mixed, roles?: list<string>, scopes?: list<string>}> $keys
     *        Key ID → entry; 'hash' is hash('sha256', $plaintextKey) in hex (any case)
     *
     * @throws InvalidApiKeyEntryException when an entry has no valid SHA-256 hex digest
     */
    public function __construct(array $keys)
    {
        $store = [];
        foreach ($keys as $keyId => $entry) {
            $hash = $entry['hash'] ?? null;
            if (!is_string($hash) || preg_match('/^[a-fA-F0-9]{64}$/', $hash) !== 1) {
                throw InvalidApiKeyEntryException::hashNotSha256((string) $keyId);
            }

            $store[$keyId] = [
                'hash' => strtolower($hash),
                'roles' => $entry['roles'] ?? [],
                'scopes' => $entry['scopes'] ?? [],
            ];
        }

        $this->keyStore = $store;
    }

    /**
     * Hashes plaintext keys — convenient for tests and local setups.
     *
     * @param array<array-key, string|array{key: string, roles?: list<string>, scopes?: list<string>}> $keys
     *
     * @throws InvalidApiKeyEntryException for an empty key
     */
    public static function fromPlaintext(#[\SensitiveParameter] array $keys): self
    {
        $entries = [];
        foreach ($keys as $keyId => $entry) {
            $plaintext = is_string($entry) ? $entry : $entry['key'];
            if ($plaintext === '') {
                throw InvalidApiKeyEntryException::emptyKey((string) $keyId);
            }

            $entries[$keyId] = [
                'hash' => hash('sha256', $plaintext),
                'roles' => is_string($entry) ? [] : ($entry['roles'] ?? []),
                'scopes' => is_string($entry) ? [] : ($entry['scopes'] ?? []),
            ];
        }

        return new self($entries);
    }

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $credential instanceof ApiKeyCredential;
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        if (!$credential instanceof ApiKeyCredential) {
            return ValidationResult::failure(FailureReason::MalformedCredential, 'Not an ApiKeyCredential');
        }

        $presented = hash('sha256', $credential->key);
        $matchedId = null;

        // Full scan on purpose (no array_find): stopping at the first match
        // would make the timing depend on the matching key's position.
        foreach ($this->keyStore as $keyId => $entry) {
            if (hash_equals($entry['hash'], $presented)) {
                $matchedId = $keyId;
            }
        }

        if ($matchedId === null) {
            return ValidationResult::failure(FailureReason::InvalidApiKey);
        }

        return ValidationResult::success([
            'sub' => (string) $matchedId,
            'roles' => $this->keyStore[$matchedId]['roles'],
            'scopes' => $this->keyStore[$matchedId]['scopes'],
        ]);
    }
}
