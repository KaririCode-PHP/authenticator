<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\ExceptionInterface;

/**
 * Root of every exception the authenticator throws.
 *
 * ARFA 1.3 P5 (Continuous Observability): each exception carries a
 * stable numeric code from the package range, so failures can be counted
 * and alerted on without parsing messages.
 *
 * Spec v4.3.3: exception base (abstract); concrete exceptions are final
 * and built through semantic static factories. Expected authentication
 * outcomes are results, not exceptions (Spec v4.3.3 §8). Every message
 * passes through {@see DiagnosticText::text()}, so text copied into it
 * cannot forge a log line (CWE-117).
 *
 * Error code ranges — kariricode/authenticator owns AU 8400–8499 and
 * 8800–8899 (ADR-012):
 *   8400–8409  ConfigurationException  (rejected at construction)
 *   8410–8429  AuthenticationException (one code per FailureReason)
 *   8430–8499  reserved, verification layer
 *   8800–8899  login, session and MFA layer — a 4.1 code maps by adding
 *              1790 (7010 → 8800)
 *
 * Ecosystem allocation (non-overlapping):
 *   1000–1499  AsyncHelper        2000–2499  EventLoop
 *   3000–3049  Async              4000–4099  Queue
 *   7000–7099  Template           7100–7199  CircuitBreaker
 *   7300–7499  Authorization      8100–8199  EventDispatcher
 *   8200–8249  Observability      8300–8399  RateLimiter
 *   8400–8499  Authenticator (this package), and 8800–8899
 *
 * Preconditions: concrete exceptions add exactly one kariricode/contract
 * exception family whenever one fits.
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\JwtValidator;
 * use KaririCode\Authenticator\Exception\AuthenticatorException;
 *
 * try {
 *     new JwtValidator(keys: []);
 * } catch (AuthenticatorException $refused) {
 *     assert($refused->getCode() === 8400);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec v4.3.3 §8.4; kariricode/contract 2.11.0 ADR-005.
 *
 * @see https://www.php.net/manual/en/class.runtimeexception.php
 *
 * @api
 */
abstract class AuthenticatorException extends \RuntimeException implements ExceptionInterface
{
    /** Every exception of the package carries a code from its range (Spec v4.3.3 §8.4); the message is made safe for logs. */
    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: DiagnosticText::text($message), code: $code, previous: $previous);
    }
}
