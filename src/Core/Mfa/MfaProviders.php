<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Mfa;

use KaririCode\Authenticator\Contract\MfaProvider;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Exception\ConfigurationException;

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
 *     $methods = new MfaProviders($totpProvider, $backupCodeProvider);
 *     $methods->enrolled('u-42'); // [MfaMethod::Totp, MfaMethod::BackupCode]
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
                throw ConfigurationException::invalidValue('MfaProviders', sprintf('two providers serve %s', $method));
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
