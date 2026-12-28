<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Enum\MfaMethod;

/**
 * One kind of second factor: whether a subject has it, how to prompt for it
 * and how to check a code.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; TOTP and backup codes ship
 * here, SMS, e-mail or WebAuthn come from the application.
 *
 * Spec v4.3.3: contract. A wrong, malformed or reused code is an expected
 * outcome: verify() returns false (Spec v4.3.3 §8). The subject comes from
 * a challenge the server issued, never from the client.
 *
 * Preconditions: verify() consumes a code it accepts, so a code passes once;
 * isEnrolled() is checked before a challenge is offered.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: challenge() may send a message; verify() records a used
 * code.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\MfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 *
 * $sms = new class () implements MfaProvider {
 *     public array $sent = [];
 *
 *     public function method(): MfaMethod
 *     {
 *         return MfaMethod::Sms;
 *     }
 *
 *     public function isEnrolled(string $subject): bool
 *     {
 *         return $subject === 'u-42';
 *     }
 *
 *     public function challenge(string $subject): void
 *     {
 *         $this->sent[$subject] = '481516';
 *     }
 *
 *     public function verify(string $subject, string $code): bool
 *     {
 *         return ($this->sent[$subject] ?? '') === $code;
 *     }
 * };
 *
 * assert((new MfaProviders($sms))->enrolled('u-42') === [MfaMethod::Sms]);
 * $sms->challenge('u-42');
 * assert($sms->verify('u-42', '481516'));
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3 (authenticator types).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
interface MfaProvider
{
    public function method(): MfaMethod;

    public function isEnrolled(string $subject): bool;

    /** Prompts the subject for a code: sends it for SMS or e-mail, nothing for an app. */
    public function challenge(string $subject): void;

    public function verify(string $subject, #[\SensitiveParameter] string $code): bool;
}
