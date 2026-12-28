<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core;

use KaririCode\Authenticator\Contract\LoginProvider;
use KaririCode\Authenticator\Exception\InvalidValueException;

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
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\ProviderRegistry;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Provider\PasswordProvider;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $hasher = new Argon2idHasher();
 * $users = new class ($hasher->hash('correct horse battery staple')) implements UserProvider {
 *     public function __construct(private HashedPassword $hash) {}
 *
 *     public function findByPrincipal(string $principal): ?UserAccount
 *     {
 *         return $principal === 'ana@example.com' ? $this->findBySubject('u-42') : null;
 *     }
 *
 *     public function findBySubject(string $subject): ?UserAccount
 *     {
 *         return new UserAccount($subject, $this->hash);
 *     }
 *
 *     public function updatePasswordHash(string $subject, HashedPassword $hash): void {}
 * };
 *
 * $providers = new ProviderRegistry(new PasswordProvider($users, $hasher));
 *
 * assert($providers->find('password') instanceof PasswordProvider);
 * assert($providers->find('ldap') === null);
 * ```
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
                throw InvalidValueException::duplicateProvider(subject: 'ProviderRegistry', provider: $provider->key());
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
