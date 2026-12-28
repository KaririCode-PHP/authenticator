<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Contract\Security\Identity;

/**
 * Maps validated claims to the principal the application works with.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): providers see claims and the
 * credential scheme, never the protocol request.
 *
 * Spec v4.3.3: Contract. The scheme is the one of the credential that was
 * actually validated, supplied by the pipeline — providers must not
 * assume a scheme, because scheme-based policies ("mTLS only") rely on
 * it (ADR-001, 4.1.0 revision). Return null when no subject can be
 * determined; the pipeline turns that into SubjectNotFound.
 *
 * Preconditions: the claims were validated by a TokenValidator, and the
 * scheme is the validated credential's.
 *
 * Thread-safety: implementations should be stateless or safe to share.
 *
 * Side effects: implementation-defined; a user-store lookup is a read.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 *
 * $provider = new ClaimsIdentityProvider();
 *
 * $claims = ['sub' => 'u-42', 'roles' => ['billing']];
 * $identity = $provider->resolve($claims, AuthenticationScheme::Bearer);
 *
 * assert($identity?->hasRole('billing') === true);
 * assert($provider->resolve([], AuthenticationScheme::Bearer) === null);
 * ```
 *
 * References: ADR-001; OpenID Connect Core 1.0 §5.1.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
 *
 * @api
 */
interface IdentityProvider
{
    /**
     * @param array<string, mixed> $claims Claims returned by the validator
     */
    public function resolve(array $claims, AuthenticationScheme $scheme): ?Identity;
}
