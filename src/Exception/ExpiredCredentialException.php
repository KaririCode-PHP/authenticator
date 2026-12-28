<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A credential past its expiration time.
 *
 * ARFA 1.3 P5 (Continuous Observability): code 8413, the stable code of
 * FailureReason::Expired; the message is its fixed client text, and the
 * internal detail for logs is `$diagnostic`.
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
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Enum\TokenType;
 * use KaririCode\Authenticator\Exception\ExpiredCredentialException;
 * use Psr\Clock\ClockInterface;
 *
 * $signer = new HmacJwtSigner(random_bytes(32));
 * $issuer = new JwtIssuer($signer, 'https://id.acme.test', 'orders');
 * $token = $issuer->issue(TokenType::Jwt, 'u-42', [], 900)->value;
 * $inAnHour = new class implements ClockInterface {
 *     public function now(): DateTimeImmutable { return new DateTimeImmutable('+1 hour'); }
 * };
 * $validator = new JwtValidator(['default' => $signer->verificationKey()],
 *     new JwtValidationPolicy(allowedAlgorithms: ['HS256']), clock: $inAnHour);
 * $verdict = $validator->validate(new BearerToken($token));
 *
 * try {
 *     AuthenticationResult::failure($verdict->reason, $verdict->detail)->requireIdentity();
 * } catch (ExpiredCredentialException $refused) {
 *     assert($refused->getCode() === 8413);
 *     assert($refused->getMessage() === 'Token has expired');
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
final class ExpiredCredentialException extends AuthenticationException implements Unauthenticated
{
    public const int CODE = 8413;

    private function __construct(string $diagnostic, ?\Throwable $previous)
    {
        parent::__construct(reason: FailureReason::Expired, diagnostic: $diagnostic, previous: $previous);
    }

    public static function detected(string $diagnostic = '', ?\Throwable $previous = null): self
    {
        return new self($diagnostic, $previous);
    }
}
