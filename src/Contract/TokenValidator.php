<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\ValidationResult;

/**
 * Proves that a credential is genuine and currently valid.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): validators chain; each one
 * claims the credential types it {@see supports()}.
 *
 * Spec v4.3.3: Contract. Implementations compare secret material in
 * constant time, return failures as {@see ValidationResult} values and
 * never resolve identities (that is {@see IdentityProvider}'s job).
 *
 * Preconditions: validate() is meaningful only for credentials supports()
 * accepts; secrets are compared in constant time.
 *
 * Thread-safety: implementations should be immutable services.
 *
 * Side effects: none, except recording state such as consumed token IDs.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 *
 * $validator = ApiKeyValidator::fromPlaintext(['billing' => 'sk_test_orders_1']);
 * $credential = new ApiKeyCredential('sk_test_orders_1');
 *
 * assert($validator->supports($credential));
 * assert($validator->validate($credential)->claims['sub'] === 'billing');
 * ```
 *
 * References: ADR-005; RFC 8725.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725
 *
 * @api
 */
interface TokenValidator
{
    public function supports(Credential $credential): bool;

    public function validate(Credential $credential): ValidationResult;
}
