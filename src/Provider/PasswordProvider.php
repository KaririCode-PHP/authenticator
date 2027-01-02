<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Provider;

use KaririCode\Authenticator\Contract\DecoyHasher;
use KaririCode\Authenticator\Contract\LoginProvider;
use KaririCode\Authenticator\Contract\PasswordHasher;
use KaririCode\Authenticator\Contract\UserProvider;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Exception\LoginDeniedException;
use KaririCode\Authenticator\ValueObject\Credentials;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use Psr\Clock\ClockInterface;

/**
 * Logs a subject in with the password stored for its account.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the accounts, the hasher and the clock
 * are injected.
 *
 * Spec v4.3.3: final provider for the key `password`. Every refusal is the
 * same LoginDeniedException::invalidCredentials() (8800), and an unknown
 * account, or one without a password, still costs one hash verification
 * against a decoy, so neither the answer nor its timing tells whether the
 * account exists. The decoy comes from the hasher when it is a
 * {@see DecoyHasher}, as both hashers of the package are; with any other the
 * provider hashes one on its first login, known account or not, so a process
 * that serves one request pays for two. A correct password stored with
 * outdated parameters is hashed again and saved (transparent rehash). The
 * identity carries `auth_time`; the hash never enters it.
 *
 * Preconditions: the UserProvider looks principals up in lower case.
 *
 * Thread-safety: the decoy is made on the first well-formed attempt and kept;
 * two first calls at once may each make one, harmlessly.
 *
 * Side effects: reads accounts; writes a rehashed password.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Security\BcryptHasher;
 * use KaririCode\Authenticator\Provider\PasswordProvider;
 * use KaririCode\Authenticator\ValueObject\Credentials;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $hasher = new BcryptHasher();
 * $users = new class ($hasher->hash('a long passphrase')) implements UserProvider {
 *     public function __construct(private HashedPassword $hash) {}
 *     public function findByPrincipal(string $principal): ?UserAccount
 *     {
 *         return new UserAccount('u-42', $this->hash);
 *     }
 *     public function findBySubject(string $subject): ?UserAccount { return null; }
 *     public function updatePasswordHash(string $subject, HashedPassword $hash): void {}
 * };
 * $provider = new PasswordProvider($users, $hasher);
 *
 * $result = $provider->login(new Credentials('ana@example.com', 'a long passphrase'));
 *
 * assert($result->isSuccess() && $result->identity?->subject === 'u-42');
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.1.1.2 (password verifiers);
 * OWASP Authentication Cheat Sheet; CWE-204; CWE-208.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/
 *
 * @api
 */
final class PasswordProvider implements LoginProvider
{
    public const string KEY = 'password';

    private const int DECOY_BYTES = 16;

    private ?HashedPassword $decoy = null;

    public function __construct(
        private readonly UserProvider $users,
        private readonly PasswordHasher $hasher,
        private readonly ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function key(): string
    {
        return self::KEY;
    }

    #[\Override]
    public function login(Credentials $credentials): LoginResult
    {
        if (!$credentials->isWellFormed()) {
            return LoginResult::failed(LoginDeniedException::invalidCredentials());
        }

        // Before the lookup: a decoy made for unknown accounts alone would tell them apart.
        $decoy = $this->decoy();
        $account = $this->users->findByPrincipal($credentials->principal);
        $hash = $account?->passwordHash;
        if ($account === null || $hash === null) {
            $this->hasher->verify($credentials->secret, $decoy);

            return LoginResult::failed(LoginDeniedException::invalidCredentials());
        }

        if (!$this->hasher->verify($credentials->secret, $hash)) {
            return LoginResult::failed(LoginDeniedException::invalidCredentials());
        }

        if ($this->hasher->needsRehash($hash)) {
            $this->users->updatePasswordHash($account->subject, $this->hasher->hash($credentials->secret));
        }

        return LoginResult::succeeded($account->identity(AuthenticationScheme::Password, $this->clock?->now() ?? new \DateTimeImmutable()));
    }

    /** A hash that no password matches, with the hasher's own cost. */
    private function decoy(): HashedPassword
    {
        return $this->decoy ??= $this->hasher instanceof DecoyHasher
            ? $this->hasher->decoy()
            : $this->hasher->hash(bin2hex(random_bytes(self::DECOY_BYTES)));
    }
}
