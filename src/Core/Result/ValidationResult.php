<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Result;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\DiagnosticText;

/**
 * What a validator concluded about one credential.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): created once through
 * the two named constructors, never modified.
 *
 * Spec v4.3.3: Value Object (`final readonly`). On success it carries the
 * validated claims; on failure a typed reason plus a detail string for
 * logs (never for clients), with control and bidirectional characters
 * escaped (CWE-117).
 *
 * Preconditions: claims are present only when valid; detail is for logs.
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
 * use KaririCode\Authenticator\Enum\FailureReason;
 *
 * $validator = ApiKeyValidator::fromPlaintext(['billing' => 'sk_test_orders_1']);
 *
 * $result = $validator->validate(new ApiKeyCredential('sk_test_unknown'));
 *
 * assert(!$result->valid && $result->claims === []);
 * assert($result->reason === FailureReason::InvalidApiKey);
 * ```
 *
 * References: ADR-005; RFC 7519 §4.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1
 *
 * @api
 */
final readonly class ValidationResult
{
    /**
     * @param array<string, mixed> $claims Validated claims (empty on failure)
     */
    private function __construct(
        public bool $valid,
        public array $claims = [],
        public ?FailureReason $reason = null,
        public string $detail = '',
    ) {}

    // ── Named Constructors ───────────────────────────────────────────────

    /**
     * @param array<string, mixed> $claims Decoded and validated claims
     */
    public static function success(array $claims): self
    {
        return new self(valid: true, claims: $claims);
    }

    /** The detail is for logs, made safe by {@see DiagnosticText::text()}. */
    public static function failure(FailureReason $reason, string $detail = ''): self
    {
        return new self(valid: false, reason: $reason, detail: DiagnosticText::text($detail));
    }
}
