<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\BreachedPasswordChecker;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use KaririCode\Authenticator\Exception\BreachedPasswordException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\ValueObject\PasswordPolicy;

/**
 * Checks a new password against the password policy before it is hashed.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): stateless; the policy and
 * the blocklist are fixed at construction.
 *
 * Spec v4.3.3: final service. Lengths count Unicode code points; the whole
 * password is compared with the context words (the account name, the
 * service name) and with the blocklist, which is consulted only for a
 * password that passed the other rules.
 *
 * Preconditions: a policy that checks breached passwords needs a checker;
 * the plaintext never reaches a message or a violation.
 *
 * Thread-safety: immutable.
 *
 * Side effects: the checker may call a remote service.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
 * use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
 * use KaririCode\Authenticator\ValueObject\PasswordPolicy;
 *
 * $enforcer = new PasswordPolicyEnforcer(
 *     null,
 *     new PasswordPolicy(minimumLength: 15, checkBreached: false),
 * );
 *
 * try {
 *     $enforcer->enforce('short1', 'ana@example.com', 'acme');
 * } catch (PasswordPolicyViolationException $exception) {
 *     $refused = $exception;
 * }
 *
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.1.1.2.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
final readonly class PasswordPolicyEnforcer
{
    /** The blocklist, or null when the policy does not check one. */
    private ?BreachedPasswordChecker $breaches;

    public function __construct(
        ?BreachedPasswordChecker $breaches,
        private PasswordPolicy $policy = new PasswordPolicy(),
    ) {
        if ($policy->checkBreached && $breaches === null) {
            throw InvalidPolicyException::breachCheckerRequired();
        }

        $this->breaches = $policy->checkBreached ? $breaches : null;
    }

    /**
     * @param string ...$contextWords Words the password must not be: the account name, the service name
     *
     * @throws PasswordPolicyViolationException when the length or a context word breaks the policy
     * @throws BreachedPasswordException         when the breach list holds the password
     * @throws BreachCheckUnavailableException    when the breach list cannot be read
     */
    public function enforce(#[\SensitiveParameter] string $password, string ...$contextWords): void
    {
        $violations = [...$this->lengthViolations($password), ...self::contextViolations($password, $contextWords)];
        if ($violations !== []) {
            throw PasswordPolicyViolationException::violations($violations);
        }

        if ($this->breaches?->isBreached($password) === true) {
            throw BreachedPasswordException::found();
        }
    }

    /** @return list<string> */
    private function lengthViolations(#[\SensitiveParameter] string $password): array
    {
        $length = mb_strlen($password, 'UTF-8');

        return match (true) {
            $length < $this->policy->minimumLength => [sprintf('at least %d characters', $this->policy->minimumLength)],
            $length > $this->policy->maximumLength => [sprintf('at most %d characters', $this->policy->maximumLength)],
            default => [],
        };
    }

    /**
     * @param array<string> $contextWords
     *
     * @return list<string>
     */
    private static function contextViolations(#[\SensitiveParameter] string $password, array $contextWords): array
    {
        $folded = mb_strtolower($password, 'UTF-8');

        return array_any($contextWords, static fn(string $word): bool => mb_strtolower($word, 'UTF-8') === $folded)
            ? ['not the account name, the service name or another word tied to the account']
            : [];
    }
}
