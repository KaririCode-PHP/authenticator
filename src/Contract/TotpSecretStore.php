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
 *     $secrets->find('u-42'); // 'JBSWY3DPEHPK3PXP…', or null when not enrolled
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
