<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * Who signed in at an external identity provider, as that provider tells
 * it.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated at construction.
 *
 * Spec v4.3.3: Value Object (`final readonly`). `externalId` is the
 * provider's stable identifier (OpenID Connect `sub`), never the e-mail,
 * which can change hands. `verifiedEmail` is set only when the provider
 * asserts the address was verified (`email_verified`), so an unverified
 * address can never be used to attach an account by mistake.
 *
 * Preconditions: a non-empty provider name and external identifier.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     new ExternalIdentity('google', $claims['sub'], $claims['email_verified'] ? $claims['email'] : null, $claims);
 *
 * References: ADR-012; OpenID Connect Core 1.0 §5.1 (standard claims) and
 * §5.7 (claim stability).
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability
 *
 * @api
 */
final readonly class ExternalIdentity
{
    /**
     * @param array<string, mixed> $claims The provider's profile claims (name, picture…)
     */
    public function __construct(
        public string $provider,
        public string $externalId,
        public ?string $verifiedEmail = null,
        public array $claims = [],
    ) {
        if ($provider === '') {
            throw ConfigurationException::emptyValue(subject: 'ExternalIdentity', setting: 'provider');
        }

        if ($externalId === '') {
            throw ConfigurationException::emptyValue(subject: 'ExternalIdentity', setting: 'external identifier');
        }
    }
}
