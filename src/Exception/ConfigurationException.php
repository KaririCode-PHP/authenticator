<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * Invalid authenticator configuration, detected when the object is built: a
 * category with one final class per rule, so a `catch` of it takes them all.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validators and adapters are
 * immutable after construction, so every configuration error surfaces once,
 * at boot, instead of as a failed login in production.
 *
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015): 8400–8409 for the verification layer and 8880–8889 for the
 * login layer (ADR-012). Each implements Configuration.
 *
 * Preconditions: messages never contain secret material and never repeat a
 * rejected value; what a handler reads is typed data of each class
 * (Specification 4.8.1 §8.4, E-047).
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
 * use KaririCode\Authenticator\Exception\ConfigurationException;
 * use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
 *
 * try {
 *     new JwtValidationPolicy(allowedAlgorithms: ['none']);
 * } catch (ConfigurationException $refused) {
 *     assert($refused instanceof UnsupportedSigningAlgorithmException);
 *     assert($refused->getCode() === 8402);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; Spec v4.3.3 §8.4–§8.5; RFC 8725
 * §3.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725#section-3.1
 *
 * @api
 */
abstract class ConfigurationException extends AuthenticatorException
{
    protected function __construct(string $message, int $code, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
