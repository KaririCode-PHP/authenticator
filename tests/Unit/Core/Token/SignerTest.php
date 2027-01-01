<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Token;

use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Token\Base64Url;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\JwtSigner;
use KaririCode\Authenticator\Core\Token\OpenSslJwtSigner;
use KaririCode\Authenticator\Core\Token\RetiredKey;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
use KaririCode\Authenticator\Tests\Fixture\Keys;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SignerTest extends TestCase
{
    // ── HmacJwtSigner ────────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function hmacAlgorithms(): iterable
    {
        yield 'HS256' => ['HS256', 32];
        yield 'HS384' => ['HS384', 48];
        yield 'HS512' => ['HS512', 64];
    }

    #[DataProvider('hmacAlgorithms')]
    #[Test]
    public function hmacSignsWithItsHash(string $algorithm, int $minimum): void
    {
        $secret = str_repeat('k', $minimum);
        $signer = new HmacJwtSigner($secret, $algorithm, 'k1');

        self::assertSame($algorithm, $signer->algorithm());
        self::assertSame('k1', $signer->keyId());
        self::assertSame($secret, $signer->verificationKey());
        self::assertSame(hash_hmac('sha' . substr($algorithm, 2), 'input', $secret, true), $signer->sign('input'));
        self::assertValidates($signer);
    }

    #[DataProvider('hmacAlgorithms')]
    #[Test]
    public function hmacSecretShorterThanTheHashIsRefused(string $algorithm, int $minimum): void
    {
        $this->expectException(UnusableSigningKeyException::class);
        $this->expectExceptionCode(UnusableSigningKeyException::CODE);
        $this->expectExceptionMessage(sprintf('%s signing key: the secret needs at least %d bytes (RFC 7518 §3.2)', $algorithm, $minimum));

        new HmacJwtSigner(str_repeat('k', $minimum - 1), $algorithm);
    }

    #[Test]
    public function hmacDefaultsAndRefusals(): void
    {
        $signer = new HmacJwtSigner(str_repeat('k', 32));

        self::assertSame(['HS256', 'default'], [$signer->algorithm(), $signer->keyId()]);
        self::assertSame(['algorithm' => 'HS256', 'keyId' => 'default', 'secret' => '[REDACTED]'], $signer->__debugInfo());
        self::assertStringNotContainsString(str_repeat('k', 32), print_r($signer, true));
        self::assertRefused(static fn(): HmacJwtSigner => new HmacJwtSigner(str_repeat('k', 32), 'RS256'), UnsupportedSigningAlgorithmException::CODE, 'The JWT algorithm is not supported; supported: HS256, HS384, HS512');
        self::assertRefused(static fn(): HmacJwtSigner => new HmacJwtSigner(str_repeat('k', 32), 'HS256', ''), UnusableSigningKeyException::CODE);
    }

    // ── OpenSslJwtSigner ─────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function asymmetricAlgorithms(): iterable
    {
        yield 'RS256' => ['RS256', 'rsa', 0];
        yield 'RS384' => ['RS384', 'rsa', 0];
        yield 'RS512' => ['RS512', 'rsa', 0];
        yield 'ES256' => ['ES256', 'prime256v1', 64];
        yield 'ES384' => ['ES384', 'secp384r1', 96];
        yield 'ES512' => ['ES512', 'secp521r1', 132];
    }

    #[DataProvider('asymmetricAlgorithms')]
    #[Test]
    public function asymmetricSignaturesVerifyWithThePublicKey(string $algorithm, string $key, int $signatureBytes): void
    {
        $signer = new OpenSslJwtSigner($key === 'rsa' ? Keys::rsa() : Keys::ec($key), $algorithm, 'k1');

        self::assertSame($algorithm, $signer->algorithm());
        self::assertSame('k1', $signer->keyId());
        self::assertStringStartsWith('-----BEGIN PUBLIC KEY-----', $signer->verificationKey());
        if ($signatureBytes > 0) {
            self::assertSame($signatureBytes, strlen($signer->sign('input')), 'JOSE R‖S of fixed width');
        }
        for ($i = 0; $i < 8; ++$i) {
            self::assertValidates($signer); // ECDSA signatures vary; repeat to cross short R and S
        }
    }

    #[Test]
    public function rsaJwkCarriesModulusAndExponent(): void
    {
        $signer = new OpenSslJwtSigner(Keys::rsa(), 'RS256', 'rsa-1');
        $details = openssl_pkey_get_details(openssl_pkey_get_private(Keys::rsa()) ?: throw new \LogicException());
        \assert(is_array($details) && is_array($details['rsa']));

        self::assertSame(
            ['kty' => 'RSA', 'n' => Base64Url::encode($details['rsa']['n']), 'e' => Base64Url::encode($details['rsa']['e']), 'kid' => 'rsa-1', 'use' => 'sig', 'alg' => 'RS256'],
            $signer->publicJwk(),
        );
    }

    /**
     * @return iterable<string, array{string, string, string, int}>
     */
    public static function curves(): iterable
    {
        yield 'P-256' => ['ES256', 'prime256v1', 'P-256', 32];
        yield 'P-384' => ['ES384', 'secp384r1', 'P-384', 48];
        yield 'P-521' => ['ES512', 'secp521r1', 'P-521', 66];
    }

    #[DataProvider('curves')]
    #[Test]
    public function ecJwkCoordinatesHaveTheirFullWidth(string $algorithm, string $curve, string $crv, int $width): void
    {
        $jwk = (new OpenSslJwtSigner(Keys::ec($curve), $algorithm, 'ec-1'))->publicJwk();

        self::assertSame(['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg'], array_keys($jwk));
        self::assertSame(['EC', $crv, 'ec-1', 'sig', $algorithm], [$jwk['kty'], $jwk['crv'], $jwk['kid'], $jwk['use'], $jwk['alg']]);
        self::assertSame($width, strlen((string) base64_decode(strtr($jwk['x'], '-_', '+/'), true)));
        self::assertSame($width, strlen((string) base64_decode(strtr($jwk['y'], '-_', '+/'), true)));
    }

    #[Test]
    public function encryptedKeyNeedsItsPassphrase(): void
    {
        $signer = new OpenSslJwtSigner(Keys::encryptedRsa('s3cret'), 'RS256', 'k1', 's3cret');

        self::assertValidates($signer);
        self::assertRefused(static fn(): OpenSslJwtSigner => new OpenSslJwtSigner(Keys::encryptedRsa('s3cret'), 'RS256', 'k1', 'wrong'), UnusableSigningKeyException::CODE);
    }

    /**
     * @return iterable<string, array{string, string, string, string}>
     */
    public static function unusableKeys(): iterable
    {
        yield 'short RSA key' => ['rsa1024', 'RS256', 'k1', 'RS256 signing key: an RSA key of at least 2048 bits is required (RFC 7518 §3.3)'];
        yield 'EC key for RSA' => ['prime256v1', 'RS256', 'k1', 'RS256 signing key: an RSA key of at least 2048 bits is required (RFC 7518 §3.3)'];
        yield 'RSA key for ECDSA' => ['rsa2048', 'ES256', 'k1', 'ES256 signing key: an EC key on curve P-256 is required (RFC 7518 §3.4)'];
        yield 'wrong curve' => ['secp384r1', 'ES256', 'k1', 'ES256 signing key: an EC key on curve P-256 is required (RFC 7518 §3.4)'];
        yield 'empty key id' => ['rsa2048', 'RS256', '', 'RS256 signing key: the key id must not be empty'];
        yield 'not a key' => ['garbage', 'RS256', 'k1', 'RS256 signing key: the private key is not a readable PEM key'];
    }

    #[DataProvider('unusableKeys')]
    #[Test]
    public function unusableKeysAreRefused(string $key, string $algorithm, string $keyId, string $message): void
    {
        $pem = match ($key) {
            'rsa1024' => Keys::rsa(1024),
            'rsa2048' => Keys::rsa(),
            'garbage' => 'not a pem',
            default => Keys::ec($key),
        };

        $this->expectException(UnusableSigningKeyException::class);
        $this->expectExceptionCode(UnusableSigningKeyException::CODE);
        $this->expectExceptionMessage($message);

        new OpenSslJwtSigner($pem, $algorithm, $keyId);
    }

    #[Test]
    public function unsupportedAlgorithmIsRefused(): void
    {
        $this->expectExceptionCode(UnsupportedSigningAlgorithmException::CODE);
        $this->expectExceptionMessage('The JWT algorithm is not supported; supported: RS256, RS384, RS512, ES256, ES384, ES512');

        try {
            new OpenSslJwtSigner(Keys::rsa(), 'PS256', 'k1');
        } catch (ConfigurationException $refused) {
            self::assertSame(['PS256', ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512']], [$refused->algorithm, $refused->supported]);

            throw $refused;
        }
    }

    #[Test]
    public function dumpHidesTheKey(): void
    {
        $signer = new OpenSslJwtSigner(Keys::rsa(), 'RS256', 'k1');

        self::assertSame(['algorithm' => 'RS256', 'keyId' => 'k1', 'key' => '[REDACTED]'], $signer->__debugInfo());
    }

    #[Test]
    public function base64UrlEncodingHasNoPadding(): void
    {
        self::assertSame('-_8', Base64Url::encode("\xfb\xff"));
        self::assertSame('YQ', Base64Url::encode('a'));
        self::assertSame('', Base64Url::encode(''));
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private static function assertValidates(JwtSigner $signer): void
    {
        $issuer = new JwtIssuer($signer, 'https://auth.example.com', 'https://api.example.com');
        $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 60);
        $result = $issuer->validator(TokenType::Jwt)->validate(new BearerToken($token->value));

        self::assertTrue($result->valid, $result->detail);
    }

    private static function assertRefused(\Closure $build, int $code, ?string $message = null): void
    {
        try {
            $build();
            self::fail('expected a ConfigurationException');
        } catch (ConfigurationException $refused) {
            self::assertSame($code, $refused->getCode());
            if ($message !== null) {
                self::assertSame($message, $refused->getMessage());
            }
        }
    }

    /** @return iterable<string, array{string}> */
    public static function textsThatAreNoSecret(): iterable
    {
        yield 'a PEM public key' => ["-----BEGIN PUBLIC KEY-----\n" . str_repeat('A', 64) . "\n-----END PUBLIC KEY-----\n"];
        yield 'PEM text after other text' => [str_repeat('x', 64) . '-----BEGIN ' . 'RSA PRIVATE KEY-----'];
        yield 'a path, whether or not the file is there' => ['file:///etc/keys/' . str_repeat('k', 64) . '.pem'];
    }

    /** JwtValidator refuses what they would sign, so the start fails and not the first request. */
    #[Group('fail-closed')]
    #[DataProvider('textsThatAreNoSecret')]
    #[Test]
    public function aTextThatIsNoSecretSignsAndVerifiesNothing(string $text): void
    {
        foreach (['HS256', 'HS384', 'HS512'] as $algorithm) {
            foreach ([static fn(): object => new HmacJwtSigner($text, $algorithm), static fn(): object => new RetiredKey('old', $algorithm, $text)] as $build) {
                try {
                    $build();
                    self::fail('it is no secret');
                } catch (UnusableSigningKeyException $refused) {
                    self::assertSame("{$algorithm} signing key: neither PEM text nor a file:// path is an HMAC secret", $refused->getMessage());
                }
            }
        }

        self::assertSame($text, (new RetiredKey('old', 'RS256', $text))->verificationKey, 'RS* and ES* take PEM text and a path');
        self::assertSame('HS256', (new HmacJwtSigner(str_repeat('s', 32) . 'file://'))->algorithm());
    }
}
