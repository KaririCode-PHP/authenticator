<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

/** Private keys in PEM, generated once per process. */
final class Keys
{
    /** @var array<string, string> */
    private static array $pems = [];

    public static function rsa(int $bits = 2048): string
    {
        return self::$pems["rsa{$bits}"] ??= self::export(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
    }

    public static function ec(string $curve): string
    {
        return self::$pems[$curve] ??= self::export(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    }

    public static function encryptedRsa(string $passphrase): string
    {
        $key = openssl_pkey_get_private(self::rsa());
        \assert($key !== false);
        openssl_pkey_export($key, $pem, $passphrase);
        \assert(\is_string($pem));

        return $pem;
    }

    /**
     * @param array<string, int|string> $options
     */
    private static function export(array $options): string
    {
        $key = openssl_pkey_new($options);
        \assert($key !== false);
        openssl_pkey_export($key, $pem);
        \assert(\is_string($pem));

        return $pem;
    }
}
