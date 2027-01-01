<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;

/**
 * Signs JWTs with HMAC (HS256, HS384, HS512) for an issuer that verifies its
 * own tokens.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the secret is fixed at
 * construction and redacted from dumps.
 *
 * Spec v4.3.3: final adapter. The secret must be at least as long as the
 * hash output (RFC 7518 §3.2), the same minimum the validator enforces.
 *
 * Preconditions: HS256 needs 32 bytes, HS384 48, HS512 64; a non-empty kid.
 * Give the secret itself: PEM text and a file:// path are refused, because
 * JwtValidator refuses every token signed with them (ADR-017).
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * $signer = new HmacJwtSigner(random_bytes(32), 'HS256', keyId: '2026-12');
 * $issuer = new JwtIssuer($signer, 'https://auth.example.com', 'orders-api');
 *
 * $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 900);
 * $result = $issuer->validator(TokenType::Jwt)->validate(new BearerToken($token->value));
 *
 * assert($result->claims['sub'] === 'u-42');
 * ```
 *
 * References: ADR-005 (redaction), ADR-012; RFC 7518 §3.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-3.2
 *
 * @api
 */
final readonly class HmacJwtSigner implements JwtSigner
{
    private const array MIN_KEY_BYTES = ['HS256' => 32, 'HS384' => 48, 'HS512' => 64];

    public function __construct(
        #[\SensitiveParameter]
        private string $secret,
        private string $algorithm = 'HS256',
        private string $keyId = 'default',
    ) {
        $minimum = self::MIN_KEY_BYTES[$algorithm] ?? throw UnsupportedSigningAlgorithmException::named($algorithm, array_keys(self::MIN_KEY_BYTES));

        if (!JwtValidationPolicy::isHmacSecret($secret)) {
            throw UnusableSigningKeyException::notASecret($algorithm);
        }

        if (strlen($secret) < $minimum) {
            throw UnusableSigningKeyException::secretTooShort(algorithm: $algorithm, minimumBytes: $minimum);
        }

        if ($keyId === '') {
            throw UnusableSigningKeyException::emptyKeyId($algorithm);
        }
    }

    #[\Override]
    public function algorithm(): string
    {
        return $this->algorithm;
    }

    #[\Override]
    public function keyId(): string
    {
        return $this->keyId;
    }

    #[\Override]
    public function sign(string $signingInput): string
    {
        return hash_hmac('sha' . substr($this->algorithm, 2), $signingInput, $this->secret, true);
    }

    #[\Override]
    public function verificationKey(): string
    {
        return $this->secret;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['algorithm' => $this->algorithm, 'keyId' => $this->keyId, 'secret' => '[REDACTED]'];
    }
}
