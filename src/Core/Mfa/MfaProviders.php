<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\MfaProvider;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Exception\InvalidValueException;

/**
 * The second factors an application offers, by method.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): fixed at construction.
 *
 * Spec v4.3.3: final class. One provider per method; a second provider for
 * the same method is a configuration error. enrolled() lists the methods a
 * subject can answer with, in the order the providers were given.
 *
 * Preconditions: distinct methods.
 *
 * Thread-safety: immutable; the providers carry their own concurrency.
 *
 * Side effects: enrolled() reads each provider's enrolment.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\BackupCodeStore;
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Mfa\BackupCodeMfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\MfaProviders;
 * use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Enum\MfaMethod;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 *
 * $secrets = new class () implements TotpSecretStore {
 *     private array $secrets = [];
 *
 *     public function find(string $subject): ?string
 *     {
 *         return $this->secrets[$subject] ?? null;
 *     }
 *
 *     public function save(string $subject, string $secret): void
 *     {
 *         $this->secrets[$subject] = $secret;
 *     }
 *
 *     public function delete(string $subject): void
 *     {
 *         unset($this->secrets[$subject]);
 *     }
 * };
 * $codes = new class () implements BackupCodeStore {
 *     private array $hashes = [];
 *
 *     public function hashes(string $subject): array
 *     {
 *         return $this->hashes[$subject] ?? [];
 *     }
 *
 *     public function consume(string $subject, string $hash): bool
 *     {
 *         $left = array_values(array_diff($this->hashes($subject), [$hash]));
 *         $used = count($left) < count($this->hashes($subject));
 *         $this->hashes[$subject] = $left;
 *
 *         return $used;
 *     }
 *
 *     public function replace(string $subject, array $hashes): void
 *     {
 *         $this->hashes[$subject] = $hashes;
 *     }
 * };
 * $secrets->save('u-42', Base32::encode(random_bytes(20)));
 *
 * $methods = new MfaProviders(
 *     new TotpMfaProvider($secrets, new TotpVerifier(new InMemoryCounterStore())),
 *     new BackupCodeMfaProvider($codes, new Argon2idHasher()),
 * );
 *
 * assert($methods->enrolled('u-42') === [MfaMethod::Totp]);   // no backup codes yet
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §2.2 (AAL2).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/aal/
 *
 * @api
 */
final readonly class MfaProviders
{
    /** @var array<string, MfaProvider> */
    private array $providers;

    public function __construct(MfaProvider ...$providers)
    {
        $byMethod = [];
        foreach ($providers as $provider) {
            $method = $provider->method()->name;
            if (isset($byMethod[$method])) {
                throw InvalidValueException::duplicateProvider(subject: 'MfaProviders', provider: $method);
            }

            $byMethod[$method] = $provider;
        }

        $this->providers = $byMethod;
    }

    public function find(MfaMethod $method): ?MfaProvider
    {
        return $this->providers[$method->name] ?? null;
    }

    /**
     * @return list<MfaMethod>
     */
    public function enrolled(string $subject): array
    {
        $methods = [];
        foreach ($this->providers as $provider) {
            if ($provider->isEnrolled($subject)) {
                $methods[] = $provider->method();
            }
        }

        return $methods;
    }
}
