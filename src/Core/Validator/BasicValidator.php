<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Validator;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\InvalidUserEntryException;

/**
 * Checks HTTP Basic credentials through a verifier closure.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the user store stays outside —
 * database, LDAP or an in-memory map are all a closure away.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). The verifier receives
 * username and password and returns the claims (with at least `sub`) or
 * null. Verifiers must be constant-time with respect to the username:
 * {@see fromHashMap()} runs password_verify() against a same-cost dummy
 * hash for unknown users so response timing does not reveal which
 * usernames exist (ASVS 5.0 V6).
 *
 * Preconditions: the verifier returns claims with sub, or null, and takes
 * the same time for unknown users.
 *
 * Thread-safety: immutable; the verifier must be safe to share.
 *
 * Side effects: none of its own; fromHashMap() spends one password hash when
 * built.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BasicCredential;
 * use KaririCode\Authenticator\Core\Validator\BasicValidator;
 *
 * $validator = BasicValidator::fromHashMap([
 *     'ana' => ['hash' => password_hash('s3cret', PASSWORD_DEFAULT), 'roles' => ['admin']],
 * ]);
 *
 * assert($validator->validate(new BasicCredential('ana', 's3cret'))->claims['roles'] === ['admin']);
 * assert(!$validator->validate(new BasicCredential('ana', 'guess'))->valid);
 * ```
 *
 * References: RFC 7617; OWASP ASVS 5.0 V6.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7617
 *
 * @api
 */
final readonly class BasicValidator implements TokenValidator
{
    /**
     * @param \Closure(string, string): (array<string, mixed>|null) $verifier Returns the claims, or null
     */
    public function __construct(
        private \Closure $verifier,
    ) {}

    /**
     * In-memory user map; hashes come from password_hash().
     *
     * @param array<array-key, array{hash?: mixed, roles?: list<string>, scopes?: list<string>}> $users
     *
     * @throws InvalidUserEntryException when an entry has no recognizable password hash
     */
    public static function fromHashMap(#[\SensitiveParameter] array $users): self
    {
        $hashes = [];
        foreach ($users as $username => $entry) {
            $hash = $entry['hash'] ?? null;
            if (!is_string($hash) || password_get_info($hash)['algo'] === null) {
                throw InvalidUserEntryException::withoutHash((string) $username);
            }

            $hashes[(string) $username] = $hash;
        }

        $dummyHash = self::dummyHashLike($hashes);

        return new self(static function (string $username, #[\SensitiveParameter] string $password) use ($users, $hashes, $dummyHash): ?array {
            $hash = $hashes[$username] ?? null;
            if ($hash === null) {
                password_verify($password, $dummyHash); // same cost as a real check

                return null;
            }

            if (!password_verify($password, $hash)) {
                return null;
            }

            return [
                'sub' => $username,
                'roles' => $users[$username]['roles'] ?? [],
                'scopes' => $users[$username]['scopes'] ?? [],
            ];
        });
    }

    #[\Override]
    public function supports(Credential $credential): bool
    {
        return $credential instanceof BasicCredential;
    }

    #[\Override]
    public function validate(Credential $credential): ValidationResult
    {
        if (!$credential instanceof BasicCredential) {
            return ValidationResult::failure(FailureReason::MalformedCredential, 'Not a BasicCredential');
        }

        if ($credential->username === '' || $credential->password === '') {
            return ValidationResult::failure(FailureReason::MalformedCredential, 'Empty username or password');
        }

        $claims = ($this->verifier)($credential->username, $credential->password);

        if (!is_array($claims)) {
            return ValidationResult::failure(FailureReason::InvalidCredentials);
        }

        return ValidationResult::success($claims);
    }

    /**
     * A throwaway hash with the algorithm and cost of the stored hashes, so
     * the unknown-user path costs as much as a real password_verify().
     *
     * @param array<string, string> $hashes
     */
    private static function dummyHashLike(array $hashes): string
    {
        $reference = $hashes === [] ? null : $hashes[array_key_first($hashes)];
        if ($reference === null) {
            return password_hash('', PASSWORD_DEFAULT);
        }

        $info = password_get_info($reference);

        /** @psalm-suppress MixedArgument Psalm's stub types password_get_info() loosely; PHPStan knows the shape */
        return password_hash('', $info['algo'] ?? PASSWORD_DEFAULT, $info['options']);
    }
}
