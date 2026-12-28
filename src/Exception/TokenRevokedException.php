<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Unauthenticated;

/**
 * A token the login layer issued that was revoked before its expiry.
 *
 * ARFA 1.3 P5 (Continuous Observability): a reused refresh token has its
 * own code, because it signals token theft and deserves an alert; other
 * revocations reach the caller as the verification layer's
 * FailureReason::Revoked.
 *
 * Spec v4.3.3: final exception with semantic factories; codes 8830–8839.
 *
 * Preconditions: messages never contain token identifiers (CWE-532).
 *
 * Thread-safety: an exception belongs to the call that built it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Token\JwtTokens;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Exception\TokenRevokedException;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\ValueObject\HashedPassword;
 * use KaririCode\Authenticator\ValueObject\UserAccount;
 *
 * $users = new class implements UserProvider {
 *     public function findByPrincipal(string $principal): ?UserAccount { return null; }
 *     public function findBySubject(string $subject): ?UserAccount { return new UserAccount('u-42'); }
 *     public function updatePasswordHash(string $subject, HashedPassword $hash): void {}
 * };
 * $tokens = new JwtTokens(
 *     new JwtIssuer(new HmacJwtSigner(random_bytes(32)), 'https://id.acme.test', 'orders'),
 *     new RevocationStore(new InMemoryCounterStore()),
 *     $users,
 * );
 * $pair = $tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password));
 * $tokens->refresh($pair->refreshToken->value);
 *
 * $reused = $tokens->refresh($pair->refreshToken->value);   // the retired token comes back
 *
 * assert($reused->failure instanceof TokenRevokedException);
 * assert($reused->failure->getCode() === 8834);
 * ```
 *
 * Family Unauthenticated (ADR-013).
 *
 * References: ADR-006 (refresh families), ADR-008 (revocation at the edge), ADR-013,
 * ADR-012; RFC 9700 §4.14.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * @api
 */
final class TokenRevokedException extends AuthenticatorException implements Unauthenticated
{
    public const int CODE = 8834;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function refreshReuse(): self
    {
        return new self('A retired refresh token came back; its family is revoked');
    }
}
