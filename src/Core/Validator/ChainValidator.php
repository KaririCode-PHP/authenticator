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
 *     $validator = new ChainValidator($jwtValidator, ApiKeyValidator::fromPlaintext($keys));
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
        /** @var TokenValidator|null $validator */
        $validator = array_find(
            $this->validators,
            static fn(TokenValidator $candidate): bool => $candidate->supports($credential),
        );

        return $validator?->validate($credential) ?? ValidationResult::failure(
            FailureReason::MalformedCredential,
            'No validator supports ' . $credential::class,
        );
    }
}
