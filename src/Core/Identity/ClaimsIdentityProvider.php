<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Identity;

use KaririCode\Authenticator\Contract\IdentityProvider;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * Builds the identity straight from validated claims — no user store.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): works for every scheme, because the
 * pipeline passes the scheme of the credential that was validated.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Roles and scopes keep
 * only non-empty strings; when the scopes claim is absent, the OAuth 2.0
 * space-separated `scope` claim is used (RFC 8693 §4.2).
 *
 * Preconditions: the claims were validated; without a non-empty string
 * subject it returns null.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 *
 * $provider = new ClaimsIdentityProvider(rolesClaim: 'permissions');
 *
 * $identity = $provider->resolve(
 *     ['sub' => 'u-42', 'permissions' => ['refund'], 'scope' => 'orders:read orders:write'],
 *     AuthenticationScheme::Bearer,
 * );
 *
 * assert($identity?->hasRole('refund') === true);
 * assert($identity->scopes === ['orders:read', 'orders:write']);
 * ```
 *
 * References: ADR-001; RFC 8693 §4.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8693#section-4.2
 *
 * @api
 */
final readonly class ClaimsIdentityProvider implements IdentityProvider
{
    public function __construct(
        private string $subjectClaim = 'sub',
        private string $rolesClaim = 'roles',
        private string $scopesClaim = 'scopes',
    ) {}

    #[\Override]
    public function resolve(array $claims, AuthenticationScheme $scheme): ?Identity
    {
        $subject = $claims[$this->subjectClaim] ?? null;
        if (!is_string($subject) || $subject === '') {
            return null;
        }

        $scopes = self::stringList($claims[$this->scopesClaim] ?? null);
        if ($scopes === [] && isset($claims['scope']) && is_string($claims['scope'])) {
            $scopes = self::stringList(explode(' ', $claims['scope']));
        }

        return new Identity(
            subject: $subject,
            scheme: $scheme,
            roles: self::stringList($claims[$this->rolesClaim] ?? null),
            scopes: $scopes,
            claims: $claims,
        );
    }

    /**
     * @return list<string>
     */
    private static function stringList(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }

        $strings = [];
        /** @var mixed $item PHP cannot type a foreach variable, and Psalm reports the element of a mixed array as a MixedAssignment until it is checked (E-077) */
        foreach ($value as $item) {
            if (is_string($item) && $item !== '') {
                $strings[] = $item;
            }
        }

        return $strings;
    }
}
