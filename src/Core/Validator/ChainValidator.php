<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;

/**
 * Delegates each credential to the first validator that supports it.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): composes per-scheme validators
 * into one multi-scheme validator.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Exactly one validator
 * decides — there is no fallback to a second validator after a failure,
 * so a rejected JWT can never be retried as something else.
 *
 * Preconditions: exactly one validator decides; order matters.
 *
 * Thread-safety: immutable.
 *
 * Side effects: those of the deciding validator.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use KaririCode\Authenticator\Core\Validator\BasicValidator;
 * use KaririCode\Authenticator\Core\Validator\ChainValidator;
 *
 * $validator = new ChainValidator(
 *     BasicValidator::fromHashMap(['ana' => ['hash' => password_hash('s3cret', PASSWORD_DEFAULT)]]),
 *     ApiKeyValidator::fromPlaintext(['billing' => 'sk_test_orders_1']),
 * );
 *
 * $result = $validator->validate(new ApiKeyCredential('sk_test_orders_1'));
 *
 * assert($result->claims['sub'] === 'billing');
 * ```
 *
 * References: ADR-001.
 *
 * @see https://en.wikipedia.org/wiki/Chain-of-responsibility_pattern
 *
 * @api
 */
final readonly class ChainValidator implements TokenValidator
{
    /** @var list<TokenValidator> */
    private array $validators;

    public function __construct(TokenValidator ...$validators)
    {
        $this->validators = array_values($validators);
    }

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return array_any($this->validators, static fn(TokenValidator $validator): bool => $validator->supports($credential));
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        foreach ($this->validators as $validator) {
            if ($validator->supports($credential)) {
                return $validator->validate($credential);
            }
        }

        return ValidationResult::failure(
            FailureReason::MalformedCredential,
            'No validator supports ' . $credential::class,
        );
    }
}
