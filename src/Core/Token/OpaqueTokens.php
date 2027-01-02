<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\TokenIssuer;
use KaririCode\Authenticator\Contract\TokenValidator;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\RefreshResult;
use KaririCode\Authenticator\Core\Validator\OpaqueTokenValidator;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPair;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use Psr\Clock\ClockInterface;

/**
 * Random access and refresh tokens whose meaning stays on the server: a
 * revocation takes effect at once and the client reads nothing from them.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the storage and the clock are
 * injected; the tokens are 256-bit random values with a type prefix.
 *
 * Spec v4.3.3: final service. A refresh issues a new pair with the stored
 * identity and consumes the presented token atomically; a used or expired
 * refresh token fails alike. The pair is stored before the token is taken, so
 * a revokeAll() that runs meanwhile leaves neither (ADR-012, amendment). The
 * storage only sees SHA-256 hashes.
 *
 * Preconditions: the storage's consume() is atomic.
 *
 * Thread-safety: immutable; the storage carries the concurrency.
 *
 * Side effects: every call but accessTokenValidator() writes to the
 * storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Token\OpaqueTokens;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $tokens = new OpaqueTokens(new InMemoryOpaqueTokenStorage());
 *
 * $pair = $tokens->issuePair($ana);
 *
 * assert(str_starts_with($pair->accessToken->value, 'kat_'));
 * assert(str_starts_with($pair->refreshToken->value, 'krt_'));
 * ```
 *
 * References: ADR-012; RFC 6750 §5.2 (token entropy); RFC 9700 §4.14.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6750#section-5.2
 *
 * @api
 */
final readonly class OpaqueTokens implements TokenIssuer
{
    public const string ACCESS_PREFIX = 'kat_';
    public const string REFRESH_PREFIX = 'krt_';

    public function __construct(
        private OpaqueTokenStorage $storage,
        private TokenPolicy $policy = new TokenPolicy(),
        private ?ClockInterface $clock = null,
    ) {}

    #[\Override]
    public function issuePair(Identity $identity): TokenPair
    {
        return new TokenPair(
            accessToken: $this->issue(type: TokenType::Opaque, identity: $identity, lifetimeSeconds: $this->policy->accessSeconds),
            refreshToken: $this->issue(type: TokenType::Refresh, identity: $identity, lifetimeSeconds: $this->policy->refreshSeconds),
        );
    }

    #[\Override]
    public function refresh(#[\SensitiveParameter] string $refreshToken): RefreshResult
    {
        $hash = self::hash($refreshToken);
        $identity = str_starts_with($refreshToken, self::REFRESH_PREFIX) ? $this->storage->find($hash) : null;
        if ($identity !== null) {
            $pair = $this->issuePair($identity);
            if ($this->storage->consume($hash) !== null) {
                return RefreshResult::succeeded($pair);
            }

            // Revoked or used by another request in between.
            $this->revoke($pair->accessToken);
            $this->revoke($pair->refreshToken);
        }

        return RefreshResult::failed(AuthenticationException::forFailure(FailureReason::InvalidCredentials, 'Unknown, expired or used refresh token'));
    }

    #[\Override]
    public function revoke(AuthToken $token): void
    {
        $this->storage->delete(self::hash($token->value));
    }

    #[\Override]
    public function revokeAll(string $subject): void
    {
        $this->storage->deleteAll($subject);
    }

    #[\Override]
    public function accessTokenValidator(): TokenValidator
    {
        return new OpaqueTokenValidator($this->storage);
    }

    private function issue(TokenType $type, Identity $identity, int $lifetimeSeconds): AuthToken
    {
        $value = ($type === TokenType::Refresh ? self::REFRESH_PREFIX : self::ACCESS_PREFIX) . bin2hex(random_bytes(32));
        $hash = self::hash($value);
        $expiresAt = new \DateTimeImmutable('@' . (($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp() + $lifetimeSeconds));
        $this->storage->store(tokenHash: $hash, identity: $identity, expiresAt: $expiresAt);

        return new AuthToken(value: $value, type: $type, expiresAt: $expiresAt, jti: $type === TokenType::Refresh ? substr($hash, 0, 32) : null);
    }

    private static function hash(#[\SensitiveParameter] string $token): string
    {
        return hash('sha256', $token);
    }
}
