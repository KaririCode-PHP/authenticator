<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A token that names an algorithm outside the allowlist.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8421, the stable code of
 * FailureReason::UnsupportedAlgorithm; the message is its fixed client text,
 * and the internal detail for logs is `$diagnostic`.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure
 * (ADR-015). Family Unauthenticated: an edge answers 401 with a challenge and
 * gRPC UNAUTHENTICATED (ADR-013, ADR-014).
 *
 * Preconditions: `$diagnostic` holds internal detail and must not reach
 * clients.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Enum\TokenType;
 * use KaririCode\Authenticator\Exception\UnsupportedTokenAlgorithmException;
 *
 * $issuer = new JwtIssuer(new HmacJwtSigner(random_bytes(32)), 'https://id.acme.test', 'orders');
 * $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 900)->value;
 * $validator = new JwtValidator(['default' => random_bytes(32)]);   // allows RS256 only
 * $verdict = $validator->validate(new BearerToken($token));
 *
 * try {
 *     AuthenticationResult::failure($verdict->reason, $verdict->detail)->requireIdentity();
 * } catch (UnsupportedTokenAlgorithmException $refused) {
 *     assert($refused->getCode() === 8421);
 *     assert($refused->algorithm === null);   // the library never sets it
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-009, ADR-013, ADR-015; RFC 9110 §15.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
 *
 * @api
 */
final class UnsupportedTokenAlgorithmException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8421;

    /** The algorithm given to named(). Null when the library raises the failure: what the client wrote is not repeated. */
    public private(set) ?string $algorithm = null;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::UnsupportedAlgorithm, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }

    public static function named(string $algorithm): self
    {
        $unsupported = new self('', null);
        $unsupported->algorithm = $algorithm;

        return $unsupported;
    }
}
