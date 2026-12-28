<?php

declare(strict_types=1);

namespace KaririCode\Authenticator;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Contract\IdentityProvider;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Core\Token\ClaimReader;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\DiagnosticText;

/**
 * Decides who sent a request, whatever the protocol: it extracts the
 * credential, validates it and resolves the identity.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): three independent stages
 * composed into one decision. ARFA 1.3 P4 (Protocol Agnosticism): the
 * extractor is the only protocol-aware stage.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Fail closed (Spec V4.3
 * §8.3): a throwable from any stage becomes an InternalError result
 * (HTTP 503 / gRPC UNAVAILABLE), never an authenticated one. The scheme
 * of the extracted credential is passed to the identity provider and
 * recorded on the result, so identities always carry the scheme that was
 * actually validated. A stage's exception message reaches the result's
 * detail with control and bidirectional characters escaped, and the subject
 * of an unresolved identity is quoted, so neither can forge a log line.
 *
 * Preconditions: the extractor, validator and identity provider are
 * configured for the same credential types; the pipeline adds no policy of
 * its own.
 *
 * Thread-safety: immutable; one instance can serve every request when its
 * collaborators are safe to share.
 *
 * Side effects: none of its own; collaborators may write (a ReplayGuard, a
 * user store).
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\AuthenticationPipeline;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $pipeline = new AuthenticationPipeline(
 *     new HttpCredentialExtractor(),
 *     ApiKeyValidator::fromPlaintext(['billing' => 'sk_test_orders_1']),
 *     new ClaimsIdentityProvider(),
 * );
 *
 * $request = new ServerRequest('GET', '/invoices', ['X-API-Key' => 'sk_test_orders_1']);
 * $result = $pipeline->authenticate($request);
 *
 * assert($result->authenticated && $result->identity->subject === 'billing');
 * ```
 *
 * References: ADR-001; Spec v4.3.3 §8.3 (fail closed); RFC 9110 §11.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-11
 *
 * @api
 */
final readonly class AuthenticationPipeline implements Authenticator
{
    public function __construct(
        private CredentialExtractor $extractor,
        private TokenValidator $validator,
        private IdentityProvider $identityProvider,
    ) {}

    #[\Override]
    public function authenticate(mixed $source): AuthenticationResult
    {
        try {
            $credential = $this->extractor->extract($source);
        } catch (\Throwable $e) {
            return AuthenticationResult::failure(FailureReason::InternalError, 'Extraction error: ' . $e->getMessage());
        }

        if ($credential === null) {
            return AuthenticationResult::failure(FailureReason::MissingCredential);
        }

        $scheme = $credential->scheme();

        try {
            $validation = $this->validator->validate($credential);
            if (!$validation->valid) {
                return AuthenticationResult::failure(
                    reason: $validation->reason ?? FailureReason::InvalidCredentials,
                    detail: $validation->detail,
                    scheme: $scheme,
                );
            }

            $identity = $this->identityProvider->resolve($validation->claims, $scheme);
        } catch (\Throwable $e) {
            return AuthenticationResult::failure(reason: FailureReason::InternalError, detail: 'Pipeline error: ' . $e->getMessage(), scheme: $scheme);
        }

        if ($identity === null) {
            $subject = ClaimReader::string($validation->claims, 'sub');

            return AuthenticationResult::failure(
                reason: FailureReason::SubjectNotFound,
                detail: 'No identity for subject ' . ($subject !== '' ? DiagnosticText::quote($subject) : '(missing)'),
                scheme: $scheme,
            );
        }

        return AuthenticationResult::success($identity, $scheme);
    }
}
