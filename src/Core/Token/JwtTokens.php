<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Contract\TokenIssuer;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Contract\UserProvider;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\RefreshResult;
use KaririCode\Authenticator\Core\Security\RevocationStore;
use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\AccountNotFoundException;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\TokenRevokedException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPair;
use KaririCode\Authenticator\ValueObject\TokenPolicy;

/**
 * JWT access and refresh tokens: issued after a login, rotated on refresh,
 * revoked one by one or all at once.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the issuer, the revocation list and
 * the account store are injected; the access-token validator it hands out
 * shares all three.
 *
 * Spec v4.3.3: final service. A refresh token belongs to a family that
 * starts at login; each refresh claims the presented token once and issues
 * a pair in the same family. A refresh token that comes back after use
 * revokes its whole family (RFC 9700 §4.14.2). The new access token is
 * built from the account as it is now, so a role removed since the login
 * leaves at the next refresh.
 *
 * Preconditions: the identity of issuePair() comes from a successful login;
 * its auth_time claim, when present, travels with the family.
 *
 * Thread-safety: immutable; the revocation store carries the concurrency.
 *
 * Side effects: refresh() and the revocations write to the revocation store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Contract\UserProvider;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Security\Argon2idHasher;
 * use KaririCode\Authenticator\Core\Security\RevocationStore;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Core\Token\JwtTokens;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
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
 * $issuer = new JwtIssuer(
 *     new HmacJwtSigner(random_bytes(32)),
 *     'https://auth.example.com',
 *     'orders-api',
 * );
 * $tokens = new JwtTokens($issuer, new RevocationStore(new InMemoryCounterStore()), $users);
 * $pair = $tokens->issuePair(new Identity('u-42', AuthenticationScheme::Password));
 *
 * assert($tokens->refresh($pair->refreshToken->value)->isSuccess());
 * assert(!$tokens->refresh($pair->refreshToken->value)->isSuccess());   // reuse is refused
 * ```
 *
 * References: ADR-006, ADR-008, ADR-010 rule 3, ADR-012, ADR-016; RFC 9068;
 * RFC 9700 §4.14.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * @api
 */
final readonly class JwtTokens implements TokenIssuer
{
    public function __construct(
        private JwtIssuer $issuer,
        private RevocationStore $revocations,
        private UserProvider $users,
        private TokenPolicy $policy = new TokenPolicy(),
    ) {}

    #[\Override]
    public function issuePair(Identity $identity): TokenPair
    {
        return $this->pair($identity, bin2hex(random_bytes(16)));
    }

    #[\Override]
    public function refresh(#[\SensitiveParameter] string $refreshToken): RefreshResult
    {
        $result = $this->issuer->validator(TokenType::Refresh)->validate(new BearerToken($refreshToken));
        if (!$result->valid) {
            return RefreshResult::failed(AuthenticationException::forFailure($result->reason ?? FailureReason::MalformedCredential, $result->detail));
        }

        $claims = $result->claims;
        $refusal = $this->refusal($claims);
        if ($refusal !== null) {
            return $refusal;
        }

        $account = $this->users->findBySubject(ClaimReader::string($claims, 'sub'));
        if ($account === null) {
            return RefreshResult::failed(AccountNotFoundException::forPrincipal());
        }

        // Claimed only now: a user store that throws leaves the token usable for the retry (ADR-016).
        if (!$this->revocations->claim(ClaimReader::string($claims, 'jti'), self::instant(ClaimReader::integer($claims, 'exp')))) {
            return $this->reused(ClaimReader::string($claims, 'fam'));
        }

        $authTime = ClaimReader::integer($claims, 'auth_time');
        $identity = $account->identity(AuthenticationScheme::Bearer, self::instant($authTime > 0 ? $authTime : ClaimReader::integer($claims, 'iat')));

        return RefreshResult::succeeded($this->pair($identity, ClaimReader::string($claims, 'fam')));
    }

    #[\Override]
    public function revoke(AuthToken $token): void
    {
        $this->revocations->revoke($token->jti ?? throw InvalidValueException::jtiRequired('JwtTokens'), $token->expiresAt);
    }

    #[\Override]
    public function revokeAll(string $subject): void
    {
        $this->revocations->revokeAll($subject);
    }

    #[\Override]
    public function accessTokenValidator(): TokenValidator
    {
        return new RevocationCheckingValidator($this->issuer->validator(TokenType::Jwt), $this->revocations);
    }

    /**
     * The failed exchange of a verified refresh token, or null when it can be
     * exchanged. It claims nothing: refresh() does, once the account is known,
     * and the claim lets one exchange succeed. Each failure is built at the line that found it (Specification
     * 4.8.1 §8.4).
     *
     * @param array<string, mixed> $claims
     */
    private function refusal(array $claims): ?RefreshResult
    {
        $tokenId = ClaimReader::string($claims, 'jti');
        $subject = ClaimReader::string($claims, 'sub');
        $family = ClaimReader::string($claims, 'fam');
        if ($tokenId === '' || $family === '' || $subject === '') {
            return RefreshResult::failed(AuthenticationException::forFailure(FailureReason::MalformedCredential, 'A refresh token needs jti, sub and fam'));
        }

        if ($this->revocations->isRevoked(tokenId: $tokenId, subject: $subject, issuedAt: ClaimReader::integer($claims, 'iat')) && !$this->revocations->isTokenRevoked($tokenId)) {
            return RefreshResult::failed(AuthenticationException::forFailure(FailureReason::Revoked, 'The subject revoked every token'));
        }

        return $this->revocations->isFamilyRevoked($family) || $this->revocations->isTokenRevoked($tokenId) ? $this->reused($family) : null;
    }

    /** A retired refresh token came back: nobody can tell the thief from the owner, so the family ends. */
    private function reused(string $family): RefreshResult
    {
        $this->revocations->revokeFamily($family);

        return RefreshResult::failed(TokenRevokedException::refreshReuse());
    }

    private function pair(Identity $identity, string $family): TokenPair
    {
        $claims = ['roles' => $identity->roles];
        if ($identity->scopes !== []) {
            $claims['scope'] = implode(' ', $identity->scopes);
        }

        $claims = [...$claims, ...array_intersect_key($identity->claims, array_flip($this->policy->copiedClaims))];

        $family = ['fam' => $family];
        $authTime = ClaimReader::integer($identity->claims, 'auth_time');
        if ($authTime > 0) {
            $family['auth_time'] = $authTime;
        }

        return new TokenPair(
            accessToken: $this->issuer->issue(type: TokenType::Jwt, subject: $identity->subject, claims: $claims, lifetimeSeconds: $this->policy->accessSeconds),
            refreshToken: $this->issuer->issue(type: TokenType::Refresh, subject: $identity->subject, claims: $family, lifetimeSeconds: $this->policy->refreshSeconds),
        );
    }

    private static function instant(int $timestamp): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . $timestamp);
    }
}
