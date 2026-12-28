<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

/**
 * The base64url encoding without padding that JOSE serializations use.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a pure function.
 *
 * Spec v4.3.3: final class with one static function and no state; decoding
 * stays in the validator, which treats its input as untrusted.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Token\Base64Url;
 *
 * assert(Base64Url::encode("\xfb\xff") === '-_8');   // no "+", "/" or padding
 * ```
 *
 * References: ADR-012; RFC 7515 §2 (Base64url Encoding); RFC 4648 §5.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-2
 *
 * @api
 */
final class Base64Url
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
