<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\ValueObject\Credentials;

/**
 * Checks one kind of login credentials: a password, a directory bind, a
 * code from another system.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; the login orchestrator picks
 * the provider by the credentials' provider key.
 *
 * Spec v4.3.3: contract. login() answers with a LoginResult: success at
 * AuthenticationLevel::Password with the identity, or a failure. Wrong
 * credentials are a result, never an exception; an exception means the
 * provider could not decide (a database down), which the orchestrator turns
 * into LoginStatus::ProviderUnavailable.
 *
 * Preconditions: the principal arrives trimmed and in lower case; a failure
 * looks the same whether the account exists or not, in content and in time
 * (CWE-204, CWE-208).
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: implementation-defined (a lookup, a password rehash).
 *
 * Example:
 *
 *     $providers = new ProviderRegistry(new PasswordProvider($users, $hasher));
 *
 * References: ADR-012; OWASP Authentication Cheat Sheet (authentication
 * responses); CWE-204; CWE-208.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
interface LoginProvider
{
    /** The Credentials::provider value this provider serves, such as 'password'. */
    public function key(): string;

    public function login(Credentials $credentials): LoginResult;
}
