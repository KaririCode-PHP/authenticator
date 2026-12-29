<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Tells whether the issuer has withdrawn a token before it expired.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the verifier asks; the issuer — the
 * login layer of this package after the merge (ADR-010) or an external
 * identity provider — answers from its own store (ADR-008). Spec
 * v4.3.3: Contract — a candidate for kariricode/contract, since it couples
 * two components.
 *
 * Preconditions: called only after signature and claims were verified;
 * tokenId is the jti, subject the sub and issuedAt the iat (NumericDate).
 * The subject and issue time let an issuer revoke every token of a subject
 * issued before a cut-off (password change, "log out everywhere"). Keep a
 * revoked token until its exp plus the clock skew of the validators, 300
 * seconds at most: they accept an expired token that long.
 *
 * Thread-safety: reads a store the issuer writes; implementations must
 * tolerate concurrent readers.
 *
 * Side effects: none — a lookup.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\RevocationList;
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * $withdrawn = new class () implements RevocationList {
 *     public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool
 *     {
 *         return $tokenId === 'jti-lost-laptop';
 *     }
 * };
 * $signer = new HmacJwtSigner(str_repeat('k', 32));
 * $issuer = new JwtIssuer($signer, 'https://auth.example.com', 'orders-api');
 * $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 900);
 * $validator = new RevocationCheckingValidator($issuer->validator(TokenType::Jwt), $withdrawn);
 *
 * assert($validator->validate(new BearerToken($token->value))->valid);
 * ```
 *
 * References: ADR-008; RFC 7009 (OAuth 2.0 Token Revocation); RFC 7519 §4.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7009
 *
 * @api
 */
interface RevocationList
{
    public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool;
}
