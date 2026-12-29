<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\RevocationList;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;

/**
 * Rejects bearer tokens the issuer revoked before they expired.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): a decorator around the validator
 * of the issuer's tokens, so revocation composes with any JWT policy. Spec
 * v4.3.3 §5: Stateless service (`final readonly`); fails closed (§8.3).
 *
 * Preconditions: wrap the validator of the issuer's tokens (usually a
 * JwtValidator); accepted bearer tokens must carry string jti and sub and a
 * numeric iat, otherwise they are malformed. Other credential types pass
 * through untouched.
 *
 * Thread-safety: immutable; the RevocationList decides.
 *
 * Side effects: one RevocationList lookup per accepted bearer token.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;
 * use KaririCode\Authenticator\Enum\FailureReason;
 * use KaririCode\Authenticator\Enum\TokenType;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $issuer = new JwtIssuer(
 *     new HmacJwtSigner(random_bytes(32)),
 *     'https://auth.example.com',
 *     'orders-api',
 * );
 * $revocations = new RevocationStore(new InMemoryCounterStore());
 * $validator = new RevocationCheckingValidator($issuer->validator(TokenType::Jwt), $revocations);
 * $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 900);
 *
 * $revocations->revoke((string) $token->jti, $token->expiresAt);
 *
 * assert($validator->validate(new BearerToken($token->value))->reason === FailureReason::Revoked);
 * ```
 *
 * References: ADR-008; RFC 7009; RFC 7519 §4.1.2, §4.1.6, §4.1.7.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7009
 *
 * @api
 */
final readonly class RevocationCheckingValidator implements TokenValidator
{
    public function __construct(
        private TokenValidator $inner,
        private RevocationList $revocations,
    ) {}

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $this->inner->supports($credential);
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        $result = $this->inner->validate($credential);

        return $result->valid && $credential instanceof BearerToken
            ? $this->checkRevocation($result)
            : $result;
    }

    private function checkRevocation(ValidationResult $result): ValidationResult
    {
        $tokenId = $result->claims['jti'] ?? null;
        $subject = $result->claims['sub'] ?? null;
        $issuedAt = $result->claims['iat'] ?? null;

        if (!is_string($tokenId) || $tokenId === '' || !is_string($subject) || !(is_int($issuedAt) || is_float($issuedAt))) {
            return ValidationResult::failure(
                FailureReason::MalformedCredential,
                'Revocation checks need the jti, sub and iat claims (RFC 7519 §4.1.2, §4.1.6, §4.1.7)',
            );
        }

        return $this->revocations->isRevoked(tokenId: $tokenId, subject: $subject, issuedAt: (int) $issuedAt)
            ? ValidationResult::failure(FailureReason::Revoked, "Revoked token: {$tokenId}")
            : $result;
    }
}
