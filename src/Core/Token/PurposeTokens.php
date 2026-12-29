<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\ValueObject\AuthToken;

/**
 * Single-use tokens for a password reset, an e-mail verification or a
 * passwordless login link.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the issuer and the revocation list are
 * injected; consumption is a claim in the shared list, so it holds across
 * processes.
 *
 * Spec v4.3.3: final service. Each purpose is its own JWT type, so a reset
 * token never opens a login link; consume() verifies through
 * {@see \KaririCode\Authenticator\Core\Validator\JwtValidator} and the revocation
 * list (ADR-010 rule 3), then claims the jti: exactly one call succeeds. A
 * revoke-all of the subject invalidates its pending purpose tokens as well.
 *
 * Preconditions: the purpose is PasswordReset, EmailVerification or
 * LoginLink.
 *
 * Thread-safety: immutable; the revocation store carries the concurrency.
 *
 * Side effects: consume() writes to the revocation store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Token\PurposeTokens;
 * use KaririCode\Authenticator\Enum\TokenType;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $purposes = new PurposeTokens(
 *     new JwtIssuer(new HmacJwtSigner(random_bytes(32)), 'https://auth.example.com', 'web'),
 *     new RevocationStore(new InMemoryCounterStore()),
 * );
 * $link = $purposes->issue(TokenType::LoginLink, 'u-42', lifetimeSeconds: 900);
 *
 * assert($purposes->consume($link->value, TokenType::LoginLink)->valid);
 * assert(!$purposes->consume($link->value, TokenType::LoginLink)->valid);   // used up
 * ```
 *
 * References: ADR-003, ADR-008, ADR-012; OWASP Forgot Password Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
 *
 * @api
 */
final readonly class PurposeTokens
{
    public function __construct(
        private JwtIssuer $issuer,
        private RevocationStore $revocations,
    ) {}

    public function issue(TokenType $purpose, string $subject, int $lifetimeSeconds): AuthToken
    {
        return $this->issuer->issue(type: self::purpose($purpose), subject: $subject, claims: [], lifetimeSeconds: $lifetimeSeconds);
    }

    /** Verifies the token and consumes it: its claims on the first use, a failure afterwards. */
    public function consume(#[\SensitiveParameter] string $token, TokenType $purpose): ValidationResult
    {
        $validator = new RevocationCheckingValidator($this->issuer->validator(self::purpose($purpose)), $this->revocations);
        $result = $validator->validate(new BearerToken($token));
        if (!$result->valid) {
            return $result;
        }

        $claimed = $this->revocations->claim(
            ClaimReader::string($result->claims, 'jti'),
            new \DateTimeImmutable('@' . ClaimReader::integer($result->claims, 'exp')),
        );

        return $claimed ? $result : ValidationResult::failure(FailureReason::Revoked, 'The token was already used');
    }

    private static function purpose(TokenType $type): TokenType
    {
        return $type->isSingleUse()
            ? $type
            : throw InvalidValueException::notASingleUsePurpose();
    }
}
