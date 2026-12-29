<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;

/**
 * Signs JWTs with RSA (RS256, RS384, RS512) or ECDSA (ES256, ES384, ES512),
 * so services that only hold the public key can verify them.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the key is checked once at
 * construction; the public key is derived from it, so the two cannot drift.
 *
 * Spec v4.3.3: final adapter. RSA keys need 2048 bits and EC keys the curve
 * of their algorithm (RFC 7518 §3.3, §3.4), the same rules the validator
 * applies; ECDSA signatures leave in JOSE form, R‖S of fixed width.
 *
 * Preconditions: a PEM private key (optionally encrypted) matching the
 * algorithm; a non-empty kid.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Token\OpenSslJwtSigner;
 *
 * $key = openssl_pkey_new([
 *     'private_key_type' => OPENSSL_KEYTYPE_EC,
 *     'curve_name' => 'prime256v1',
 * ]);
 * assert($key !== false && openssl_pkey_export($key, $pem));
 *
 * $signer = new OpenSslJwtSigner($pem, 'ES256', '2026-12');
 * $jwks = ['keys' => [$signer->publicJwk()]];   // serve at /.well-known/jwks.json
 *
 * assert($jwks['keys'][0]['crv'] === 'P-256' && strlen($signer->sign('header.payload')) === 64);
 * ```
 *
 * References: ADR-012; RFC 7518 §3.3, §3.4, §6; RFC 7517 §4.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-3.4
 *
 * @api
 */
final readonly class OpenSslJwtSigner implements JwtSigner
{
    /** Curve, JWK crv and R/S width of each ECDSA algorithm. */
    private const array CURVES = [
        'ES256' => ['prime256v1', 'P-256', 32],
        'ES384' => ['secp384r1', 'P-384', 48],
        'ES512' => ['secp521r1', 'P-521', 66],
    ];

    private const array RSA = ['RS256', 'RS384', 'RS512'];

    private \OpenSSLAsymmetricKey $key;

    /** @var array<mixed> */
    private array $details;

    public function __construct(
        #[\SensitiveParameter]
        string $privateKeyPem,
        private string $algorithm,
        private string $keyId,
        #[\SensitiveParameter]
        ?string $passphrase = null,
    ) {
        if (!in_array($algorithm, self::RSA, true) && !isset(self::CURVES[$algorithm])) {
            throw UnsupportedSigningAlgorithmException::named($algorithm, [...self::RSA, ...array_keys(self::CURVES)]);
        }

        $key = openssl_pkey_get_private($privateKeyPem, $passphrase);
        if ($key === false) {
            throw UnusableSigningKeyException::unreadablePrivateKey($algorithm);
        }

        $details = self::arrayOf(openssl_pkey_get_details($key));

        if ($keyId === '') {
            throw UnusableSigningKeyException::emptyKeyId($algorithm);
        }

        $curve = self::CURVES[$algorithm] ?? null;
        if ($curve === null && !self::isStrongRsaKey($details)) {
            throw UnusableSigningKeyException::rsaKeyTooWeak($algorithm);
        }

        if ($curve !== null && !self::isOnCurve($curve, $details)) {
            throw UnusableSigningKeyException::wrongCurve(algorithm: $algorithm, curve: $curve[1]);
        }

        $this->key = $key;
        $this->details = $details;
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
        $signature = '';
        if (!openssl_sign($signingInput, $signature, $this->key, 'sha' . substr($this->algorithm, 2))) {
            throw UnusableSigningKeyException::keyCannotSign($this->algorithm);
        }

        $bytes = self::text($signature);

        return isset(self::CURVES[$this->algorithm]) ? self::derToJose($bytes, self::CURVES[$this->algorithm][2]) : $bytes;
    }

    #[\Override]
    public function verificationKey(): string
    {
        return self::text($this->details['key'] ?? null);
    }

    /**
     * The public key as a JWK (RFC 7517 §4), with kid, use and alg, for a
     * JWK Set the verifiers fetch.
     *
     * @return array<string, string>
     */
    public function publicJwk(): array
    {
        $curve = self::CURVES[$this->algorithm] ?? null;
        $key = $curve === null
            ? ['kty' => 'RSA', 'n' => Base64Url::encode($this->component('rsa', 'n')), 'e' => Base64Url::encode($this->component('rsa', 'e'))]
            : ['kty' => 'EC', 'crv' => $curve[1], 'x' => self::coordinate($this->component('ec', 'x'), $curve[2]), 'y' => self::coordinate($this->component('ec', 'y'), $curve[2])];

        return [...$key, 'kid' => $this->keyId, 'use' => 'sig', 'alg' => $this->algorithm];
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['algorithm' => $this->algorithm, 'keyId' => $this->keyId, 'key' => '[REDACTED]'];
    }

    /**
     * @param array<mixed> $details
     */
    private static function isStrongRsaKey(array $details): bool
    {
        return ($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA && self::integerOf($details['bits'] ?? null) >= 2048;
    }

    /**
     * @param array{string, string, int} $curve
     * @param array<mixed>               $details
     */
    private static function isOnCurve(array $curve, array $details): bool
    {
        return ($details['type'] ?? null) === OPENSSL_KEYTYPE_EC && (self::arrayOf($details['ec'] ?? null)['curve_name'] ?? null) === $curve[0];
    }

    /** The bytes of a key component. */
    private function component(string $family, string $name): string
    {
        return self::text(self::arrayOf($this->details[$family] ?? null)[$name] ?? null);
    }

    /** An EC coordinate, left-padded to the curve's width (RFC 7518 §6.2.1.2) and base64url-encoded. */
    private static function coordinate(string $bytes, int $width): string
    {
        return Base64Url::encode(str_pad($bytes, $width, "\x00", STR_PAD_LEFT));
    }

    /** OpenSSL's DER ECDSA signature → JOSE R‖S, each integer left-padded to $width. */
    private static function derToJose(string $der, int $width): string
    {
        $offset = (ord($der[1]) & 0x80) === 0 ? 2 : 2 + (ord($der[1]) & 0x7F);
        $jose = '';
        for ($integer = 0; $integer < 2; ++$integer) {
            $length = ord($der[$offset + 1]);
            $jose .= str_pad(ltrim(substr($der, $offset + 2, $length), "\x00"), $width, "\x00", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $jose;
    }

    private static function text(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    private static function integerOf(mixed $value): int
    {
        return is_int($value) ? $value : 0;
    }

    /**
     * @return array<mixed>
     */
    private static function arrayOf(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }
}
