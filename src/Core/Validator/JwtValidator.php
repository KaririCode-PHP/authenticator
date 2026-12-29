<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\InvalidSigningKeyException;
use KaririCode\Authenticator\Exception\NoSigningKeysException;
use Psr\Clock\ClockInterface;

/**
 * Accepts a JWT only when a key you configured signed it and its claims meet
 * your policy.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): validates bearer tokens whatever
 * protocol carried them.
 *
 * Spec v4.3.3: Stateless service (`final readonly`); all state lives in the
 * optional {@see ReplayGuard}. Keys come only from configuration — the
 * jku, x5u and jwk header parameters are ignored (ASVS 5.0 9.1.3).
 *
 * Verification order (each step fails closed):
 *   1. JOSE header: `alg`/`kid` are strings, no `crit` (RFC 7515 §4.1.11),
 *      `alg` in the allowlist, `typ` when the policy requires one
 *   2. key by `kid`, then "default", then the only key configured
 *   3. key/algorithm binding — HS* never with PEM text or a file:// path
 *      (ADR-017), and at least as long as the hash (RFC 7518 §3.2); RS* only
 *      with RSA ≥ 2048 bits (§3.3); ES* only with an EC key on the
 *      algorithm's curve (§3.4).
 *      This is the "additional control against key confusion" ASVS 5.0
 *      9.1.2 asks for when symmetric and asymmetric algorithms are mixed,
 *      and RFC 8725 §3.1's "each key used with exactly one algorithm".
 *   4. signature (constant-time for HMAC) — before any claim is read
 *      (ASVS 5.0 9.1.1)
 *   5. exp/nbf as NumericDate with clock skew (RFC 7519 §4.1.4–4.1.5,
 *      ASVS 5.0 9.2.1), iss, aud allowlist (ASVS 5.0 9.2.3)
 *   6. jti replay check when a ReplayGuard is configured
 *
 * Preconditions: at least one key, none empty. The issuer, the audience and
 * the token type are checked only when the policy names them: name them
 * whenever the issuer also signs tokens for other services.
 *
 * Thread-safety: immutable; state lives in the optional ReplayGuard.
 *
 * Side effects: consumes the jti in the ReplayGuard when one is configured.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Enum\FailureReason;
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * $secret = str_repeat('k', 32);
 * $issuer = new JwtIssuer(new HmacJwtSigner($secret), 'https://auth.example.com', 'orders-api');
 * $jwt = $issuer->issue(TokenType::Jwt, 'u-42', [], 900)->value;
 *
 * $validator = new JwtValidator(
 *     keys: ['default' => $secret],
 *     policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], audiences: ['billing-api']),
 * );
 * $result = $validator->validate(new BearerToken($jwt));
 *
 * assert($result->reason === FailureReason::InvalidAudience);
 * ```
 *
 * References: ADR-004; ADR-005; ADR-017; RFC 7515–7519; RFC 8725; OWASP ASVS 5.0 V9.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-3
 *
 * @api
 */
final readonly class JwtValidator implements TokenValidator
{
    private const array HASH_ALGORITHMS = [
        'HS256' => 'sha256', 'HS384' => 'sha384', 'HS512' => 'sha512',
        'RS256' => 'sha256', 'RS384' => 'sha384', 'RS512' => 'sha512',
        'ES256' => 'sha256', 'ES384' => 'sha384', 'ES512' => 'sha512',
    ];

    private const array OPENSSL_ALGORITHMS = [
        'sha256' => OPENSSL_ALGO_SHA256,
        'sha384' => OPENSSL_ALGO_SHA384,
        'sha512' => OPENSSL_ALGO_SHA512,
    ];

    /** RFC 7518 §3.2: an HMAC key at least as long as the hash output. */
    private const array HMAC_MIN_KEY_BYTES = ['HS256' => 32, 'HS384' => 48, 'HS512' => 64];

    /** RFC 7518 §3.4: curve and R/S component length per algorithm. */
    private const array EC_CURVES = ['ES256' => 'prime256v1', 'ES384' => 'secp384r1', 'ES512' => 'secp521r1'];

    private const array EC_COMPONENT_BYTES = ['ES256' => 32, 'ES384' => 48, 'ES512' => 66];

    private const int RSA_MIN_BITS = 2048;

    /** Replay TTL for tokens without exp (only reachable when exp is optional). */
    private const int DEFAULT_REPLAY_TTL = 3600;

    /** The longest replay TTL, 100 years: an exp beyond the integers must not wrap to a short one. */
    private const float MAX_REPLAY_TTL = 3_155_760_000.0;

    /**
     * @param array<array-key, string> $keys  kid => HMAC secret or PEM public key;
     *                                     "default" is the fallback key
     * @param ClockInterface|null   $clock PSR-20 clock; the system time when null
     *
     * @throws NoSigningKeysException without keys, 8401 for an empty key
     */
    public function __construct(
        #[\SensitiveParameter]
        private array $keys,
        private JwtValidationPolicy $policy = new JwtValidationPolicy(),
        private ?ReplayGuard $replayGuard = null,
        private ?ClockInterface $clock = null,
    ) {
        if ($keys === []) {
            throw NoSigningKeysException::forValidator();
        }

        foreach ($keys as $keyId => $key) {
            if ($key === '') {
                throw InvalidSigningKeyException::empty((string) $keyId);
            }
        }
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'keys' => array_fill_keys(array_keys($this->keys), '[REDACTED]'),
            'policy' => $this->policy,
            'replayGuard' => $this->replayGuard,
            'clock' => $this->clock,
        ];
    }

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $credential instanceof BearerToken && $credential->isJwtFormat();
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        if (!$credential instanceof BearerToken) {
            return self::malformed('JwtValidator only handles bearer tokens');
        }

        $segments = explode('.', $credential->token);
        if (count($segments) !== 3) {
            return self::malformed('A JWS compact serialization has exactly three segments');
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $segments;

        $header = self::decodeSegment($encodedHeader);
        if ($header === null) {
            return self::malformed('The JOSE header is not a base64url-encoded JSON object');
        }

        return $this->verifySignature(header: $header, signingInput: "{$encodedHeader}.{$encodedPayload}", encodedSignature: $encodedSignature)
            ?? $this->validateClaims($encodedPayload);
    }

    // ── Header and signature ─────────────────────────────────────────────

    /**
     * @param array<string, mixed> $header
     */
    private function verifySignature(array $header, string $signingInput, string $encodedSignature): ?ValidationResult
    {
        $algorithm = $header['alg'] ?? null;
        $keyId = $header['kid'] ?? null;
        if (!is_string($algorithm) || !(is_string($keyId) || $keyId === null)) {
            return self::malformed('The alg and kid header parameters must be strings');
        }

        $headerFailure = $this->checkHeaderPolicy($algorithm, $header);
        if ($headerFailure !== null) {
            return $headerFailure;
        }

        $key = $this->resolveKey($keyId);
        if ($key === null) {
            return ValidationResult::failure(FailureReason::UnknownKeyId, $keyId === null ? 'No kid header and no default key' : 'No key for the kid header');
        }

        return self::checkSignature(algorithm: $algorithm, key: $key, signingInput: $signingInput, encodedSignature: $encodedSignature);
    }

    private static function checkSignature(string $algorithm, string $key, string $signingInput, string $encodedSignature): ?ValidationResult
    {
        $signature = self::base64UrlDecode($encodedSignature);
        if ($signature === null) {
            return self::malformed('The signature is not base64url-encoded');
        }

        return str_starts_with($algorithm, 'HS')
            ? self::checkHmac(algorithm: $algorithm, key: $key, signingInput: $signingInput, signature: $signature)
            : self::checkAsymmetric(algorithm: $algorithm, key: $key, signingInput: $signingInput, signature: $signature);
    }

    /**
     * @param array<string, mixed> $header
     */
    private function checkHeaderPolicy(string $algorithm, array $header): ?ValidationResult
    {
        if (array_key_exists('crit', $header)) {
            return self::malformed('Critical header extensions are not supported (RFC 7515 §4.1.11)');
        }

        if (!in_array($algorithm, $this->policy->allowedAlgorithms, true)) {
            return ValidationResult::failure(FailureReason::UnsupportedAlgorithm, 'The alg header names an algorithm outside the allowlist');
        }

        if (!$this->policy->acceptsType($header['typ'] ?? null)) {
            return ValidationResult::failure(FailureReason::InvalidTokenType, 'Unexpected typ header (RFC 8725 §3.11)');
        }

        return null;
    }

    private function resolveKey(?string $keyId): ?string
    {
        if ($keyId !== null && isset($this->keys[$keyId])) {
            return $this->keys[$keyId];
        }

        if (isset($this->keys['default'])) {
            return $this->keys['default'];
        }

        return count($this->keys) === 1 ? $this->keys[array_key_first($this->keys)] : null;
    }

    private static function checkHmac(string $algorithm, string $key, string $signingInput, string $signature): ?ValidationResult
    {
        if (self::isPublicKey($key)) {
            return self::keyRejected($algorithm, 'neither PEM text nor a file:// path is an HMAC secret');
        }

        $minimum = self::HMAC_MIN_KEY_BYTES[$algorithm];
        if (strlen($key) < $minimum) {
            return self::keyRejected($algorithm, "HMAC keys need at least {$minimum} bytes (RFC 7518 §3.2)");
        }

        $expected = hash_hmac(self::HASH_ALGORITHMS[$algorithm], $signingInput, $key, true);

        return hash_equals($expected, $signature)
            ? null
            : ValidationResult::failure(FailureReason::InvalidSignature, 'Signature mismatch');
    }

    /** PEM text, or a file:// path, from which OpenSSL reads a key: neither is a secret, whether or not the file is there (ADR-017). */
    private static function isPublicKey(string $key): bool
    {
        return str_contains($key, '-----BEGIN') || str_starts_with($key, 'file://');
    }

    private static function checkAsymmetric(string $algorithm, string $key, string $signingInput, string $signature): ?ValidationResult
    {
        $publicKey = openssl_pkey_get_public($key);
        $details = $publicKey === false ? false : openssl_pkey_get_details($publicKey);
        if ($publicKey === false || $details === false) {
            return self::keyRejected($algorithm, 'the configured key is not a PEM public key');
        }

        $keyProblem = self::keyProblem($algorithm, $details);
        if ($keyProblem !== null) {
            return self::keyRejected($algorithm, $keyProblem);
        }

        $encoded = str_starts_with($algorithm, 'ES')
            ? self::rawToDer($signature, self::EC_COMPONENT_BYTES[$algorithm])
            : $signature;
        if ($encoded === null) {
            return ValidationResult::failure(FailureReason::InvalidSignature, 'ECDSA signature has the wrong length (RFC 7518 §3.4)');
        }

        $verified = openssl_verify(
            $signingInput,
            $encoded,
            $publicKey,
            self::OPENSSL_ALGORITHMS[self::HASH_ALGORITHMS[$algorithm]],
        );

        return $verified === 1
            ? null
            : ValidationResult::failure(FailureReason::InvalidSignature, 'Signature mismatch');
    }

    /**
     * @param array<mixed> $details openssl_pkey_get_details() output
     */
    private static function keyProblem(string $algorithm, array $details): ?string
    {
        return str_starts_with($algorithm, 'RS')
            ? self::rsaKeyProblem($details)
            : self::ecKeyProblem($algorithm, $details);
    }

    /**
     * @param array<mixed> $details
     */
    private static function rsaKeyProblem(array $details): ?string
    {
        if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return 'RS* algorithms need an RSA key';
        }

        return isset($details['bits']) && is_int($details['bits']) && $details['bits'] >= self::RSA_MIN_BITS ? null : 'RSA keys need at least 2048 bits (RFC 7518 §3.3)';
    }

    /**
     * @param array<mixed> $details
     */
    private static function ecKeyProblem(string $algorithm, array $details): ?string
    {
        return ($details['type'] ?? null) === OPENSSL_KEYTYPE_EC
            && isset($details['ec'])
            && is_array($details['ec'])
            && ($details['ec']['curve_name'] ?? null) === self::EC_CURVES[$algorithm]
            ? null
            : sprintf('%s needs an EC key on curve %s (RFC 7518 §3.4)', $algorithm, self::EC_CURVES[$algorithm]);
    }

    // ── Claims ───────────────────────────────────────────────────────────

    private function validateClaims(string $encodedPayload): ValidationResult
    {
        $claims = self::decodeSegment($encodedPayload);
        if ($claims === null) {
            return self::malformed('The payload is not a base64url-encoded JSON object');
        }

        $now = $this->clock === null ? time() : $this->clock->now()->getTimestamp();

        return $this->checkExpiration($claims, $now)
            ?? $this->checkNotBefore($claims, $now)
            ?? $this->checkIssuerAndAudience($claims)
            ?? $this->checkReplay($claims, $now)
            ?? ValidationResult::success($claims);
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function checkExpiration(array $claims, int $now): ?ValidationResult
    {
        $expiration = $claims['exp'] ?? null;

        if ($expiration === null) {
            return $this->policy->requireExpiration ? self::malformed('The exp claim is required by the validation policy') : null;
        }

        if (!is_int($expiration) && !is_float($expiration)) {
            return self::malformed('exp must be a NumericDate (RFC 7519 §4.1.4)');
        }

        // RFC 7519 §4.1.4: valid only while now < exp (plus the leeway).
        return (float) $now >= (float) $expiration + (float) $this->policy->clockSkew
            ? ValidationResult::failure(FailureReason::Expired, sprintf('Token expired at %d', (int) $expiration))
            : null;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function checkNotBefore(array $claims, int $now): ?ValidationResult
    {
        $notBefore = $claims['nbf'] ?? null;

        if ($notBefore === null) {
            return null;
        }

        if (!is_int($notBefore) && !is_float($notBefore)) {
            return self::malformed('nbf must be a NumericDate (RFC 7519 §4.1.5)');
        }

        // RFC 7519 §4.1.5: valid from nbf on (minus the leeway).
        return (float) ($now + $this->policy->clockSkew) < (float) $notBefore
            ? ValidationResult::failure(FailureReason::NotYetValid, sprintf('Token not valid before %d', (int) $notBefore))
            : null;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function checkIssuerAndAudience(array $claims): ?ValidationResult
    {
        if ($this->policy->issuer !== null && ($claims['iss'] ?? null) !== $this->policy->issuer) {
            return ValidationResult::failure(FailureReason::InvalidIssuer, 'Unexpected issuer');
        }

        if ($this->policy->audiences === []) {
            return null;
        }

        // RFC 7519 §4.1.3: "aud" is one string or an array of them.
        $accepted = array_any(
            (array) ($claims['aud'] ?? null),
            fn(mixed $value): bool => is_string($value) && in_array($value, $this->policy->audiences, true),
        );

        return $accepted ? null : ValidationResult::failure(FailureReason::InvalidAudience, 'No accepted audience in aud');
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function checkReplay(array $claims, int $now): ?ValidationResult
    {
        if ($this->replayGuard === null) {
            return null;
        }

        $tokenId = $claims['jti'] ?? null;
        if (!is_string($tokenId) || $tokenId === '') {
            return self::malformed('Replay protection needs a jti that is a non-empty string (RFC 7519 §4.1.7)');
        }

        $ttl = isset($claims['exp']) && (is_int($claims['exp']) || is_float($claims['exp']))
            ? (int) min(self::MAX_REPLAY_TTL, ceil((float) $claims['exp'] + (float) $this->policy->clockSkew - (float) $now))
            : self::DEFAULT_REPLAY_TTL;

        return $this->replayGuard->consume($tokenId, max(1, $ttl))
            ? null
            : ValidationResult::failure(FailureReason::ReplayDetected, "Replayed jti: {$tokenId}");
    }

    // ── Encoding ─────────────────────────────────────────────────────────

    /**
     * @return array<string, mixed>|null Null unless the segment is a JSON object
     */
    private static function decodeSegment(string $segment): ?array
    {
        $json = self::base64UrlDecode($segment);
        if ($json === null) {
            return null;
        }

        try {
            $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        // RFC 7515 §4 and RFC 7519 §7.2: header and claims are JSON objects;
        // "[]" and "{}" decode to the same PHP array, so look at the text.
        if (!is_array($data) || !str_starts_with(ltrim($json), '{')) {
            return null;
        }

        /** @var array<string, mixed> $data a JSON object; neither PHPStan nor Psalm types the names json_decode() gives an object, and PHP turns a numeric name into an integer key that no claim check reads (E-077) */
        return $data;
    }

    /** RFC 7515 §2: URL-safe alphabet, no padding, nothing else. */
    private static function base64UrlDecode(string $input): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]+$/', $input) !== 1) {
            return null;
        }

        $decoded = base64_decode(strtr($input, '-_', '+/'), true);

        // Reject non-canonical encodings (spare trailing bits), so one token
        // has exactly one string form.
        if ($decoded === false || rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=') !== $input) {
            return null;
        }

        return $decoded;
    }

    /**
     * JWS carries ECDSA signatures as R || S (RFC 7518 §3.4); OpenSSL
     * expects the DER SEQUENCE { INTEGER r, INTEGER s } (X.690).
     */
    private static function rawToDer(string $raw, int $componentLength): ?string
    {
        if (strlen($raw) !== $componentLength * 2) {
            return null;
        }

        $sequence = self::derInteger(substr($raw, 0, $componentLength))
            . self::derInteger(substr($raw, $componentLength));

        return "\x30" . self::derLength(strlen($sequence)) . $sequence;
    }

    private static function derInteger(string $component): string
    {
        $value = ltrim($component, "\x00");
        if ($value === '' || ord($value[0]) >= 0x80) {
            $value = "\x00" . $value; // keep the INTEGER positive
        }

        return "\x02" . self::derLength(strlen($value)) . $value;
    }

    /**
     * DER length octets (X.690 §8.1.3): short form below 128, long form
     * otherwise — ES512 sequences are ~136 bytes long.
     */
    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = '';
        for ($value = $length; $value > 0; $value >>= 8) {
            $bytes = chr($value & 0xFF) . $bytes;
        }

        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function malformed(string $detail): ValidationResult
    {
        return ValidationResult::failure(FailureReason::MalformedCredential, $detail);
    }

    private static function keyRejected(string $algorithm, string $problem): ValidationResult
    {
        return ValidationResult::failure(
            FailureReason::InvalidSignature,
            "Key rejected for {$algorithm}: {$problem} (RFC 8725 §3.1)",
        );
    }
}
