<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

/**
 * Where each subject's confirmed TOTP secret lives.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; usually a column of the
 * account table, ideally encrypted at rest.
 *
 * Spec v4.3.3: contract. Secrets are Base32 strings, as authenticator apps
 * exchange them; only a confirmed enrolment is saved.
 *
 * Preconditions: secrets are stored encrypted or in a protected store
 * (they are symmetric keys, not hashes).
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: save() and delete() write to the store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\TotpSecretStore;
 * use KaririCode\Authenticator\Core\Mfa\Base32;
 * use KaririCode\Authenticator\Core\Mfa\TotpMfaProvider;
 * use KaririCode\Authenticator\Core\Mfa\TotpVerifier;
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
 *
 * $provider = new TotpMfaProvider($secrets, new TotpVerifier(new InMemoryCounterStore()));
 * assert(!$provider->isEnrolled('u-42'));
 *
 * $secrets->save('u-42', Base32::encode(random_bytes(20)));
 * assert($provider->isEnrolled('u-42'));
 * ```
 *
 * References: ADR-012; RFC 6238 §5.1 (secret protection).
 *
 * @see https://www.rfc-editor.org/rfc/rfc6238#section-5.1
 *
 * @api
 */
interface TotpSecretStore
{
    public function find(string $subject): ?string;

    public function save(string $subject, #[\SensitiveParameter] string $secret): void;

    public function delete(string $subject): void;
}
