<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A new password the component does not accept: a category with one final
 * class for the rules of the policy, one for a breached password and one
 * for a breach check that could not answer.
 *
 * ARFA 1.3 P5 (Continuous Observability): every class lists what the form
 * that asked for the password shows, in `$violations`, so a handler can
 * catch the category and show the list; the code says which failure it was.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: the base of one final class per
 * code (ADR-015), 8890–8899. The rules and the breach list are Validation;
 * a breach check that could not answer is Runtime (ADR-014).
 *
 * Preconditions: the message and the violations never contain the password.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
 * use KaririCode\Authenticator\Exception\PasswordRejectedException;
 * use KaririCode\Authenticator\ValueObject\PasswordPolicy;
 *
 * $enforcer = new PasswordPolicyEnforcer(null, new PasswordPolicy(checkBreached: false));
 *
 * try {
 *     $enforcer->enforce('ana@example.com', 'ana@example.com');   // the account name as context
 * } catch (PasswordRejectedException $refused) {
 *     assert(count($refused->violations) === 1);   // text to show next to the password field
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
abstract class PasswordRejectedException extends AuthenticatorException
{
    /**
     * What the form shows, one line per failed rule; never the password.
     *
     * @var list<string>
     */
    public protected(set) array $violations = [];

    /**
     * @param list<string> $violations
     */
    protected function __construct(string $message, int $code, array $violations, ?\Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
        $this->violations = $violations;
    }
}
