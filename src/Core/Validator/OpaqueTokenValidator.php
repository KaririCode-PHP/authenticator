<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Core\Token\OpaqueTokens;
use KaririCode\Authenticator\Enum\FailureReason;

/**
 * Validates the opaque access tokens of {@see OpaqueTokens} by looking them
 * up in their storage.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a TokenValidator like the JWT one, so
 * the pipeline, the PSR-15 middleware and the gRPC interceptor accept
 * opaque tokens unchanged.
 *
 * Spec v4.3.3: final validator. The stored identity becomes claims (`sub`,
 * `roles`, `scopes` and its own claims) for the pipeline's IdentityProvider;
 * an unknown, expired or revoked token fails as InvalidCredentials.
 *
 * Preconditions: tokens carry the access prefix; the storage receives the
 * token's SHA-256 only.
 *
 * Thread-safety: immutable.
 *
 * Side effects: reads the storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Token\OpaqueTokens;
 * use KaririCode\Authenticator\Core\Validator\OpaqueTokenValidator;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $storage = new InMemoryOpaqueTokenStorage();
 * $tokens = new OpaqueTokens($storage);
 * $pair = $tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password));
 *
 * $validator = new OpaqueTokenValidator($storage);
 * $result = $validator->validate(new BearerToken($pair->accessToken->value));
 *
 * assert($result->claims['sub'] === 'u-42');
 * ```
 *
 * References: ADR-012; RFC 6750 §2.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6750#section-2.1
 *
 * @api
 */
final readonly class OpaqueTokenValidator implements TokenValidator
{
    public function __construct(private OpaqueTokenStorage $storage) {}

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $credential instanceof BearerToken && str_starts_with($credential->token, OpaqueTokens::ACCESS_PREFIX);
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        if (!$this->supports($credential) || !$credential instanceof BearerToken) {
            return ValidationResult::failure(FailureReason::MalformedCredential, 'Not an opaque access token');
        }

        $identity = $this->storage->find(hash('sha256', $credential->token));

        return $identity === null
            ? ValidationResult::failure(FailureReason::InvalidCredentials, 'Unknown, expired or revoked opaque token')
            : ValidationResult::success([...$identity->claims, 'sub' => $identity->subject, 'roles' => $identity->roles, 'scopes' => $identity->scopes]);
    }
}
