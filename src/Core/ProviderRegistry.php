<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\LoginProvider;
use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * The login providers an application accepts, by key.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): fixed at construction.
 *
 * Spec v4.3.3: final class. Each provider serves the key it declares; two
 * providers with the same key are a configuration error, refused at once
 * rather than letting one silently shadow the other.
 *
 * Preconditions: distinct keys.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $providers = new ProviderRegistry(new PasswordProvider($users, $hasher), $ldapProvider);
 *     $providers->find('password'); // PasswordProvider
 *
 * References: ADR-012.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
 *
 * @api
 */
final readonly class ProviderRegistry
{
    /** @var array<string, LoginProvider> */
    private array $providers;

    public function __construct(LoginProvider ...$providers)
    {
        $byKey = [];
        foreach ($providers as $provider) {
            if (isset($byKey[$provider->key()])) {
                throw ConfigurationException::invalidValue('ProviderRegistry', sprintf('two providers serve the key "%s"', $provider->key()));
            }

            $byKey[$provider->key()] = $provider;
        }

        $this->providers = $byKey;
    }

    public function find(string $key): ?LoginProvider
    {
        return $this->providers[$key] ?? null;
    }
}
