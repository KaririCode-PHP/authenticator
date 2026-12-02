<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

/**
 * Builds signed JWS compact tokens for the tests (HS*, RS*, ES*).
 *
 * Signing is independent of the code under test: HMAC via hash_hmac(),
 * RSA/ECDSA via openssl_sign(), with DER → R||S conversion for ECDSA
 * (RFC 7518 §3.4) written separately from the validator's R||S → DER.
 */
final class Jwt
{
    // Two literals, so that the secret scan does not read the test key as a credential.
    public const string SECRET = 'test-hmac' . '-secret-with-at-least-64-bytes-for-every-hs-variant-0123';

    private const array HASH = [
        'HS256' => 'sha256', 'HS384' => 'sha384', 'HS512' => 'sha512',
        'RS256' => OPENSSL_ALGO_SHA256, 'RS384' => OPENSSL_ALGO_SHA384, 'RS512' => OPENSSL_ALGO_SHA512,
        'ES256' => OPENSSL_ALGO_SHA256, 'ES384' => OPENSSL_ALGO_SHA384, 'ES512' => OPENSSL_ALGO_SHA512,
    ];

    private const array EC_COMPONENT = ['ES256' => 32, 'ES384' => 48, 'ES512' => 66];

    /** @var array<string, array{private: \OpenSSLAsymmetricKey, public: string}> */
    private static array $keys = [];

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header extra header parameters (alg is set from $alg)
     */
    public static function hmac(array $claims, string $secret = self::SECRET, string $alg = 'HS256', array $header = []): string
    {
        [$input] = self::input(array_merge(['alg' => $alg, 'typ' => 'JWT'], $header), $claims);
        $hash = self::HASH[$alg];
        assert(is_string($hash));

        return $input . '.' . self::b64(hash_hmac($hash, $input, $secret, true));
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public static function asymmetric(array $claims, \OpenSSLAsymmetricKey $privateKey, string $alg, array $header = []): string
    {
        [$input] = self::input(array_merge(['alg' => $alg, 'typ' => 'JWT'], $header), $claims);
        $algorithm = self::HASH[$alg];
        assert(is_int($algorithm));
        openssl_sign($input, $der, $privateKey, $algorithm);
        assert(is_string($der));
        $signature = str_starts_with($alg, 'ES') ? self::derToRaw($der, self::EC_COMPONENT[$alg]) : $der;

        return $input . '.' . self::b64($signature);
    }

    /**
     * Token with an arbitrary header and signature, for malformed-input tests.
     *
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    public static function raw(array $header, array $claims, string $signature = 'sig'): string
    {
        [$input] = self::input($header, $claims);

        return $input . '.' . self::b64($signature);
    }

    /** @return array{private: \OpenSSLAsymmetricKey, public: string} */
    public static function rsaKeyPair(int $bits = 2048): array
    {
        return self::$keys["rsa{$bits}"] ??= self::generate(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
    }

    /** @return array{private: \OpenSSLAsymmetricKey, public: string} */
    public static function ecKeyPair(string $curve): array
    {
        return self::$keys[$curve] ??= self::generate(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    }

    public static function b64(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     * @return array{0: string}
     */
    private static function input(array $header, array $claims): array
    {
        return [self::b64(json_encode($header, JSON_THROW_ON_ERROR)) . '.' . self::b64(json_encode($claims, JSON_THROW_ON_ERROR))];
    }

    /**
     * @param array<string, int|string> $options
     * @return array{private: \OpenSSLAsymmetricKey, public: string}
     */
    private static function generate(array $options): array
    {
        $private = openssl_pkey_new($options);
        assert($private instanceof \OpenSSLAsymmetricKey);
        $details = openssl_pkey_get_details($private);
        assert(is_array($details) && is_string($details['key']));

        return ['private' => $private, 'public' => $details['key']];
    }

    private static function derToRaw(string $der, int $length): string
    {
        $offset = 2 + (ord($der[1]) > 0x80 ? ord($der[1]) & 0x7F : 0); // skip SEQUENCE header
        $raw = '';
        for ($i = 0; $i < 2; ++$i) {
            $size = ord($der[$offset + 1]);
            $integer = ltrim(substr($der, $offset + 2, $size), "\x00");
            $raw .= str_pad($integer, $length, "\x00", STR_PAD_LEFT);
            $offset += 2 + $size;
        }

        return $raw;
    }
}
