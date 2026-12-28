<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Exception\InvalidValueException;

/**
 * An account as the application stores it, before anyone logged in to it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): the account and the identity
 * are separate values. The password hash stays here; the identity a
 * successful login builds from the account carries no secret, so sessions,
 * tokens and logs never receive the hash.
 *
 * Spec v4.3.3: Value Object (`final readonly`). ADR-010 rule 1 maps the
 * login layer's fields onto claims: the tenant under `tid`, the e-mail
 * address under `email`, and the login instant under `auth_time` (OIDC Core
 * §2), which {@see identity()} sets.
 *
 * Preconditions: the subject is non-empty; claims hold only what an identity
 * may carry; `auth_time` is replaced at login.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $account = new UserAccount('u-42', roles: ['buyer', 'buyer'], claims: ['tid' => 'acme']);
 *
 * $at = new DateTimeImmutable('2027-01-04 10:00 UTC');
 * $identity = $account->identity(AuthenticationScheme::Password, $at);
 *
 * assert($identity->roles === ['buyer']);
 * assert($identity->claim('auth_time') === $at->getTimestamp());
 * ```
 *
 * References: ADR-010 rule 1, ADR-012; OpenID Connect Core 1.0 §2.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#IDToken
 *
 * @api
 */
final readonly class UserAccount
{
    /** @var list<string> */
    public array $roles;

    /**
     * @param list<string>         $roles
     * @param array<string, mixed> $claims
     */
    public function __construct(
        public string $subject,
        #[\SensitiveParameter]
        public ?HashedPassword $passwordHash = null,
        array $roles = [],
        public array $claims = [],
    ) {
        if ($subject === '') {
            throw InvalidValueException::empty(subject: 'UserAccount', setting: 'subject');
        }

        $this->roles = array_values(array_unique($roles));
    }

    /** The identity this account takes once a login through $scheme succeeded at $authenticatedAt. */
    public function identity(AuthenticationScheme $scheme, \DateTimeImmutable $authenticatedAt): Identity
    {
        return new Identity(
            subject: $this->subject,
            scheme: $scheme,
            roles: $this->roles,
            claims: [...$this->claims, 'auth_time' => $authenticatedAt->getTimestamp()],
        );
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'subject' => $this->subject,
            'roles' => $this->roles,
            'claims' => $this->claims,
            'passwordHash' => $this->passwordHash === null ? null : '[REDACTED]',
        ];
    }
}
