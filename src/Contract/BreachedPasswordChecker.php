<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;

/**
 * A blocklist of passwords known to attackers: breach corpora, common
 * passwords, dictionary words.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; the Pwned Passwords range API,
 * a local list or a database implements it.
 *
 * Spec v4.3.3: contract. A checker that cannot answer refuses the password
 * instead of letting it through: the policy fails closed (Spec v4.3.3 §8.3).
 *
 * Preconditions: the whole password is compared, never a part of it; the
 * plaintext leaves the process only in a k-anonymous form.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: implementations may call a remote service or a cache.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\BreachedPasswordChecker;
 * use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
 * use KaririCode\Authenticator\Exception\BreachedPasswordException;
 *
 * $blocklist = new class () implements BreachedPasswordChecker {
 *     public function isBreached(string $password): bool
 *     {
 *         return in_array($password, ['password123456789', 'qwertyuiopasdfgh'], true);
 *     }
 * };
 *
 * try {
 *     (new PasswordPolicyEnforcer($blocklist))->enforce('password123456789');
 * } catch (BreachedPasswordException $exception) {
 *     $refused = $exception;
 * }
 *
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.1.1.2 (blocklist).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
interface BreachedPasswordChecker
{
    /**
     * @throws BreachCheckUnavailableException 8892 when the blocklist cannot be read
     */
    public function isBreached(#[\SensitiveParameter] string $password): bool;
}
