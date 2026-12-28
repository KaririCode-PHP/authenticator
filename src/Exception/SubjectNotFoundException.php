<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A credential whose subject has no account.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8423, the stable code of
 * FailureReason::SubjectNotFound; the message is its fixed client text, and
 * the internal detail for logs is `$diagnostic`.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure
 * (ADR-015). Family Unauthenticated: an edge answers 401 with a challenge and
 * gRPC UNAUTHENTICATED (ADR-013, ADR-014).
 *
 * Preconditions: `$diagnostic` holds internal detail and must not reach
 * clients.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\AuthenticationPipeline;
 * use KaririCode\Authenticator\Contract\IdentityProvider;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Exception\SubjectNotFoundException;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $deleted = new class implements IdentityProvider {
 *     public function resolve(array $claims, AuthenticationScheme $scheme): null { return null; }
 * };
 * $pipeline = new AuthenticationPipeline(new HttpCredentialExtractor(),
 *     ApiKeyValidator::fromPlaintext(['warehouse' => 'demo-key']), $deleted);
 * $request = new ServerRequest('GET', '/orders', ['X-API-Key' => 'demo-key']);
 *
 * try {
 *     $pipeline->authenticate($request)->requireIdentity();
 * } catch (SubjectNotFoundException $refused) {
 *     assert($refused->getCode() === 8423);
 *     assert($refused->diagnostic === 'No identity for subject "warehouse"');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-009, ADR-013, ADR-015; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class SubjectNotFoundException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8423;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::SubjectNotFound, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }
}
