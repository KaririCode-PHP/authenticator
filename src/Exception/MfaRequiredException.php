<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * A step that needs a second factor before it can go on.
 *
 * ARFA 1.3 P5 (Continuous Observability): counted apart from failures,
 * since a required challenge is the expected path for enrolled accounts.
 *
 * Spec v4.3.3: final exception with a semantic factory; codes 8850–8859.
 *
 * Preconditions: the challenge token is opaque, short-lived and single-use;
 * it is not part of the message.
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     throw MfaRequiredException::challenge($challengeToken);
 *
 * References: ADR-012; NIST SP 800-63B-4 §2 (authenticator assurance
 * levels).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 */
final class MfaRequiredException extends AuthenticatorException
{
    public const int CHALLENGE = 8850;

    private function __construct(string $message, int $code, #[\SensitiveParameter] public readonly string $challengeToken)
    {
        parent::__construct($message, $code);
    }

    public static function challenge(#[\SensitiveParameter] string $challengeToken): self
    {
        return new self('A second factor is required to go on', self::CHALLENGE, $challengeToken);
    }
}
