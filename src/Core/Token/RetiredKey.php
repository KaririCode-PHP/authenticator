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
 * to the algorithm; {@see \KaririCode\Authenticator\Core\Validator\JwtValidator}
 * checks its type and size on every use.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $issuer = new JwtIssuer($newSigner, $iss, $aud, retiredKeys: [
 *         new RetiredKey('2026-06', 'ES256', $oldPublicKeyPem),
 *     ]);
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
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['keyId' => $this->keyId, 'algorithm' => $this->algorithm, 'verificationKey' => '[REDACTED]'];
    }
}
