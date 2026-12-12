<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\ConfigurationException;

/**
 * A token the login layer issued: its value, purpose, expiry and identifier.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): created once by an issuer;
 * the value never appears in a dump or a string cast.
 *
 * Spec v4.3.3: Value Object (`final readonly`). Every token but an opaque
 * one carries a jti, which revocation and single use need (ADR-003).
 *
 * Preconditions: the value is non-empty; a jti is present when the type
 * requires one.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $pair = $tokens->issuePair($identity);
 *     $pair->accessToken->value;       // the bearer credential for the client
 *     $pair->accessToken->expiresAt;   // DateTimeImmutable
 *
 * References: ADR-003, ADR-005, ADR-012; RFC 7519 §4.1.7.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7
 *
 * @api
 */
final readonly class AuthToken
{
    public function __construct(
        #[\SensitiveParameter]
        public string $value,
        public TokenType $type,
        public \DateTimeImmutable $expiresAt,
        public ?string $jti = null,
    ) {
        if ($value === '') {
            throw ConfigurationException::invalidValue('AuthToken', 'the value must not be empty');
        }

        if ($type->requiresJti() && ($jti === null || $jti === '')) {
            throw ConfigurationException::invalidValue('AuthToken', sprintf('a %s token needs a jti (ADR-003)', $type->name));
        }
    }

    /** Seconds left before the expiry, never negative. */
    public function remainingSeconds(\DateTimeImmutable $now): int
    {
        return max(0, $this->expiresAt->getTimestamp() - $now->getTimestamp());
    }

    /** @return array<string, string|null> */
    public function __debugInfo(): array
    {
        return [
            'type' => $this->type->name,
            'expiresAt' => $this->expiresAt->format(\DateTimeInterface::ATOM),
            'jti' => $this->jti,
            'value' => '[REDACTED]',
        ];
    }
}
