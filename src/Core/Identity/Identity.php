<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Identity;

use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Contract\Security\Identity as IdentityContract;

/**
 * An authenticated principal: who it is, how it proved it, and what it
 * may claim.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): immutable after the
 * pipeline builds it.
 *
 * Spec v4.3.3: Value Object (`final readonly`). `scheme` is the scheme of
 * the credential that was actually validated (supplied by the pipeline),
 * so policies such as "admin endpoints require mTLS" can rely on it.
 * The five constructor parameters are the object's fields; call sites
 * use named arguments.
 *
 * Preconditions: subject is the stable identifier (the OIDC sub); duplicate
 * roles and scopes are dropped on construction; claims are verified claims
 * only; a claim present with a null value reads as null.
 *
 * Thread-safety: immutable; share one instance per call.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 *
 * $identity = new Identity(
 *     subject: 'u-42',
 *     scheme: AuthenticationScheme::Bearer,
 *     roles: ['support'],
 *     scopes: ['orders:read'],
 *     claims: ['tid' => 'acme'],
 * );
 *
 * assert($identity->hasAnyRole('admin', 'support'));
 * assert(!$identity->hasAllScopes('orders:read', 'orders:write'));
 * assert($identity->claim('tid') === 'acme');
 * ```
 *
 * References: ADR-003; kariricode/contract Security\Identity; OpenID Connect
 * Core 1.0 §5.1.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
 *
 * @api
 */
final readonly class Identity implements IdentityContract
{
    /** @var list<string> */
    public array $roles;

    /** @var list<string> */
    public array $scopes;

    /**
     * @param list<string>         $roles  Duplicates are dropped (contract precondition)
     * @param list<string>         $scopes Duplicates are dropped (contract precondition)
     * @param array<string, mixed> $claims All validated claims
     */
    public function __construct(
        public string $subject,
        public AuthenticationScheme $scheme,
        array $roles = [],
        array $scopes = [],
        public array $claims = [],
    ) {
        $this->roles = array_values(array_unique($roles));
        $this->scopes = array_values(array_unique($scopes));
    }

    #[\Override]
    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    #[\Override]
    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    #[\Override]
    public function hasAnyRole(string ...$roles): bool
    {
        return array_any($roles, fn(string $role): bool => $this->hasRole($role));
    }

    #[\Override]
    public function hasAllScopes(string ...$scopes): bool
    {
        return array_all($scopes, fn(string $scope): bool => $this->hasScope($scope));
    }

    /** A claim that is present with a null value is returned as null, not replaced by the default. */
    #[\Override]
    public function claim(string $key, mixed $default = null): mixed
    {
        return array_key_exists($key, $this->claims) ? $this->claims[$key] : $default;
    }

    #[\Override]
    public function isAnonymous(): bool
    {
        return false;
    }
}
