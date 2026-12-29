<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Runtime;

/**
 * A breach check that could not answer, so the new password cannot be
 * accepted now.
 *
 * ARFA 1.3 P5 (Continuous Observability): a fault of the server, not of the
 * password (ADR-014); the failure of the checker is the previous exception.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * Family Runtime; code 8892 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\HibpBreachedPasswordChecker;
 * use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
 * use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
 * use Nyholm\Psr7\Factory\Psr17Factory;
 * use Nyholm\Psr7\Response;
 * use Psr\Http\Client\ClientInterface;
 * use Psr\Http\Message\RequestInterface;
 * use Psr\Http\Message\ResponseInterface;
 *
 * $offline = new class implements ClientInterface {
 *     public function sendRequest(RequestInterface $request): ResponseInterface
 *     {
 *         return new Response(503);
 *     }
 * };
 * $checker = new HibpBreachedPasswordChecker($offline, new Psr17Factory());
 * $enforcer = new PasswordPolicyEnforcer($checker);
 *
 * try {
 *     $enforcer->enforce('a long passphrase nobody has used');
 * } catch (BreachCheckUnavailableException $refused) {
 *     assert($refused->getCode() === 8892);   // ask again later: the password is not accepted
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; NIST SP 800-63B-4 §3.1.1.2.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/passwords/
 *
 * @api
 */
final class BreachCheckUnavailableException extends PasswordRejectedException implements Runtime
{
    public const int CODE = 8892;

    /**
     * @param list<string> $violations
     */
    private function __construct(string $message, array $violations, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: self::CODE, violations: $violations, previous: $previous);
    }

    public static function checkerFailed(?\Throwable $previous = null): self
    {
        return new self(
            message: 'The breach check is unavailable; the password cannot be accepted now',
            violations: ['the password could not be checked; try again later'],
            previous: $previous,
        );
    }
}
