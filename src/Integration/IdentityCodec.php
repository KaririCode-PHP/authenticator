<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * Turns an identity into JSON for a store and back, refusing anything that
 * does not read back as a valid identity.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): pure functions.
 *
 * Spec v4.3.3: final class with static functions and no state. decode()
 * fails closed: a value that is not a JSON string, a missing subject, an
 * unknown scheme, a role or scope that is not a string, or claims that are
 * not an object with string names give null, never a coerced identity.
 * Nothing is unserialized as PHP (CWE-502).
 *
 * Preconditions: claim names are not numeric strings (PHP turns them into
 * integer keys, which decode() refuses) and claim values encode as JSON.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none; encode() throws \JsonException for a value JSON cannot
 * hold, such as invalid UTF-8.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\IdentityCodec;
 *
 * $identity = new Identity('u-42', AuthenticationScheme::Password, roles: ['admin']);
 *
 * $json = IdentityCodec::encode($identity);
 *
 * assert(IdentityCodec::decode($json)?->hasRole('admin') === true);
 * assert(IdentityCodec::decode('{}') === null);   // not a valid identity
 * ```
 *
 * References: ADR-012; RFC 8259 (JSON); CWE-502.
 *
 * @see https://cwe.mitre.org/data/definitions/502.html
 *
 * @api
 */
final class IdentityCodec
{
    public static function encode(Identity $identity): string
    {
        return json_encode(
            [
                'sub' => $identity->subject,
                'scheme' => $identity->scheme->value,
                'roles' => $identity->roles,
                'scopes' => $identity->scopes,
                'claims' => (object) $identity->claims,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        );
    }

    /** The identity in a stored value; null for anything else, a store's miss (false, null) included. */
    public static function decode(mixed $json): ?Identity
    {
        $data = is_string($json) ? json_decode($json, true) : null;
        if (!is_array($data)) {
            return null;
        }

        $data += ['sub' => null, 'scheme' => null, 'roles' => null, 'scopes' => null, 'claims' => null];
        $subject = self::text($data['sub']);
        $scheme = self::scheme($data['scheme']);
        $roles = self::strings($data['roles']);
        $scopes = self::strings($data['scopes']);
        $claims = self::claims($data['claims']);
        if ($subject === null || $scheme === null || $roles === null || $scopes === null || $claims === null) {
            return null;
        }

        return new Identity(subject: $subject, scheme: $scheme, roles: $roles, scopes: $scopes, claims: $claims);
    }

    /** A non-empty string, or null. */
    private static function text(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    private static function scheme(mixed $value): ?AuthenticationScheme
    {
        return is_string($value) ? AuthenticationScheme::tryFrom($value) : null;
    }

    /**
     * @return list<string>|null
     */
    private static function strings(mixed $value): ?array
    {
        if (!is_array($value)) {
            return null;
        }

        $strings = array_values(array_filter($value, 'is_string'));

        return $strings === $value ? $strings : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function claims(mixed $value): ?array
    {
        if (!is_array($value) || self::strings(array_keys($value)) === null) {
            return null;
        }

        /** @var array<string, mixed> $claims every name is a string, as checked above; neither PHPStan nor Psalm narrows the key type of an array from a check of array_keys() (E-077) */
        $claims = $value;

        return $claims;
    }
}
