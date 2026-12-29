<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\ValueObject\ExternalIdentity;
use KaririCode\Authenticator\ValueObject\UserAccount;

/**
 * The application's accounts as seen from external identity providers: the
 * links, and the policy for identities without one.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port over the application's user
 * store.
 *
 * Spec v4.3.3: contract. find() follows the link from the provider and its
 * external identifier, never from the e-mail. register() decides what an
 * unlinked identity gets: a new account, an existing account the policy
 * allows it to join, or nothing (null); whatever it returns, it links.
 * Only identities whose e-mail the provider verified reach register().
 *
 * Preconditions: links are unique per provider and external identifier.
 *
 * Thread-safety: implementations must allow concurrent calls; two first
 * logins of one identity must not create two accounts.
 *
 * Side effects: register() writes accounts and links.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\ExternalAccounts;
 * use KaririCode\Authenticator\ValueObject\ExternalIdentity;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $accounts = new class () implements ExternalAccounts {
 *     public function find(ExternalIdentity $identity): ?UserAccount
 *     {
 *         return $identity->externalId === '1029' ? new UserAccount('u-42') : null;
 *     }
 *
 *     public function register(ExternalIdentity $identity): ?UserAccount
 *     {
 *         return new UserAccount('u-' . $identity->externalId);
 *     }
 * };
 * $customer = new ExternalIdentity('google', '7731', verifiedEmail: 'bia@example.com');
 *
 * $account = $accounts->find($customer) ?? $accounts->register($customer);
 *
 * assert($account?->subject === 'u-7731');
 * ```
 *
 * References: ADR-012; OpenID Connect Core 1.0 §5.7 (claim stability).
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability
 *
 * @api
 */
interface ExternalAccounts
{
    public function find(ExternalIdentity $identity): ?UserAccount;

    public function register(ExternalIdentity $identity): ?UserAccount;
}
