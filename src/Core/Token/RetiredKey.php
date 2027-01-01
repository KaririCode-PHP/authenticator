<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;

/**
 * A key that signed tokens before the current one and still verifies them.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a value the issuer reads when
 * it builds a validator.
 *
 * Spec v4.3.3: final value object. It holds the verification key only, so the
 * private half of an RSA or EC pair can be destroyed as soon as the new key
 * signs; an HMAC secret verifies and signs, so it stays a secret.
 *
 * Preconditions: the key is the PEM public key or the HMAC secret that belongs
 * to the algorithm. PEM text and a file:// path are no HMAC secret and are
 * refused; {@see \KaririCode\Authenticator\Core\Validator\JwtValidator} checks
 * the type and the size on every use.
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
 * use KaririCode\Authenticator\Core\Token\RetiredKey;
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * $old = new HmacJwtSigner(str_repeat('o', 32), keyId: '2026-06');
 * $new = new HmacJwtSigner(str_repeat('n', 32), keyId: '2026-12');
 * $before = new JwtIssuer($old, 'https://auth.example.com', 'orders-api');
 * $after = new JwtIssuer($new, 'https://auth.example.com', 'orders-api', retiredKeys: [
 *     new RetiredKey('2026-06', 'HS256', $old->verificationKey()),
 * ]);
 *
 * $token = $before->issue(TokenType::Jwt, 'u-42', [], 900);
 *
 * assert($after->validator(TokenType::Jwt)->validate(new BearerToken($token->value))->valid);
 * ```
 *
 * References: ADR-016; RFC 7517 §4.5 (kid and key rollover).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7517#section-4.5
 *
 * @api
 */
final readonly class RetiredKey
{
    public function __construct(
        public string $keyId,
        public string $algorithm,
        #[\SensitiveParameter]
        public string $verificationKey,
    ) {
        if (!in_array($algorithm, JwtValidationPolicy::SUPPORTED_ALGORITHMS, true)) {
            throw UnsupportedSigningAlgorithmException::named($algorithm, JwtValidationPolicy::SUPPORTED_ALGORITHMS);
        }

        if ($keyId === '') {
            throw UnusableSigningKeyException::emptyKeyId($algorithm);
        }

        if ($verificationKey === '') {
            throw InvalidSigningKeyException::empty($keyId);
        }

        if (str_starts_with($algorithm, 'HS') && !JwtValidationPolicy::isHmacSecret($verificationKey)) {
            throw UnusableSigningKeyException::notASecret($algorithm);
        }
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['keyId' => $this->keyId, 'algorithm' => $this->algorithm, 'verificationKey' => '[REDACTED]'];
    }
}
