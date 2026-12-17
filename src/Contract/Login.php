<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;

/**
 * Logs a subject in: the first factor, the second when one is due, and the
 * audit of both.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): no HTTP or cookie type; the
 * application carries tokens in whatever its transport offers.
 *
 * Spec v4.3.3: contract (the 4.1 login Authenticator, renamed by ADR-010).
 * Every method answers with a LoginResult and never throws for a refused
 * login. A result with LoginStatus::MfaRequired carries the challenge token
 * that completeMfa() takes. afterFirstFactor() brings a login checked
 * elsewhere, such as SocialLogin, through the same second step and audit.
 * Sessions and tokens are issued by the application from the identity of a
 * successful result.
 *
 * Preconditions: the device token, when given, is the cookie value from
 * TrustedDevices::trust(); a step-up asks for login() again and checks
 * LoginResult::satisfies().
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: counters, challenges, audit events.
 *
 * Example:
 *
 *     $result = $login->login(new Credentials($email, $password), $context, $deviceCookie);
 *     if ($result->status === LoginStatus::MfaRequired) {
 *         $result = $login->completeMfa($result->challengeToken ?? '', MfaMethod::Totp, $code, $context);
 *     }
 *
 * References: ADR-010; ADR-012; NIST SP 800-63B-4 §2 (assurance levels).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 *
 * @api
 */
interface Login
{
    public function login(Credentials $credentials, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult;

    public function completeMfa(#[\SensitiveParameter] string $challengeToken, MfaMethod $method, #[\SensitiveParameter] string $code, AuthenticationContext $context): LoginResult;

    public function afterFirstFactor(LoginResult $firstFactor, string $provider, AuthenticationContext $context, #[\SensitiveParameter] ?string $deviceToken = null): LoginResult;
}
