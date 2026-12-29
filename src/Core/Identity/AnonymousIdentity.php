<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Identity;

use KaririCode\Contract\Security\Identity as IdentityContract;

/**
 * Null object for requests that are not authenticated.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): holds no state beyond
 * constants, so every instance is interchangeable.
 *
 * Spec v4.3.3: Value Object (`final readonly`). Every role or scope check
 * answers false — except {@see hasAllScopes()} with no arguments, which is
 * vacuously true like on any identity; guard authorization decisions with
 * {@see isAnonymous()}.
 *
 * Preconditions: subject is "anonymous"; roles, scopes and claims are empty;
 * hasAllScopes() without arguments is true.
 *
 * Thread-safety: immutable; every instance is interchangeable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\AnonymousIdentity;
 *
 * $identity = new AnonymousIdentity();
 *
 * assert($identity->isAnonymous());
 * assert(!$identity->hasRole('admin') && !$identity->hasScope('orders:read'));
 * ```
 *
 * References: ADR-003; kariricode/contract Security\Identity.
 *
 * @see https://en.wikipedia.org/wiki/Null_object_pattern
 *
 * @api
 */
final readonly class AnonymousIdentity implements IdentityContract
{
    public string $subject;

    /** @var list<string> */
    public array $roles;

    /** @var list<string> */
    public array $scopes;

    /** @var array<string, mixed> */
    public array $claims;

    public function __construct()
    {
        $this->subject = 'anonymous';
        $this->roles = [];
        $this->scopes = [];
        $this->claims = [];
    }

    #[\Override]
    public function hasRole(string $role): bool
    {
        return false;
    }

    #[\Override]
    public function hasScope(string $scope): bool
    {
        return false;
    }

    #[\Override]
    public function hasAnyRole(string ...$roles): bool
    {
        return false;
    }

    #[\Override]
    public function hasAllScopes(string ...$scopes): bool
    {
        return $scopes === [];
    }

    #[\Override]
    public function claim(string $key, mixed $default = null): mixed
    {
        return $default;
    }

    #[\Override]
    public function isAnonymous(): bool
    {
        return true;
    }
}
