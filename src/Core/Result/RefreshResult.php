<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Result;

use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\ValueObject\TokenPair;

/**
 * What a refresh produced: a rotated token pair or the reason it was refused.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): built through its two named
 * constructors, so exactly one of the fields is set.
 *
 * Spec v4.3.3: Value Object (`final readonly`). A refused refresh is an
 * expected outcome (the client logs in again), so it is a result, not an
 * exception (Spec v4.3.3 §8).
 *
 * Preconditions: tokens and failure are mutually exclusive.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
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
 * $pair = $tokens->issuePair($ana);
 *
 * $first = $tokens->refresh($pair->refreshToken->value);
 * $second = $tokens->refresh($pair->refreshToken->value);
 *
 * assert($first->isSuccess() && $first->tokens !== null);
 * assert(!$second->isSuccess() && $second->failure !== null);
 * ```
 *
 * References: ADR-006, ADR-012; RFC 9700 §4.14.2 (refresh token rotation).
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * @api
 */
final readonly class RefreshResult
{
    private function __construct(
        public ?TokenPair $tokens,
        public ?AuthenticatorException $failure,
    ) {}

    public static function succeeded(TokenPair $tokens): self
    {
        return new self($tokens, null);
    }

    public static function failed(AuthenticatorException $failure): self
    {
        return new self(null, $failure);
    }

    public function isSuccess(): bool
    {
        return $this->tokens !== null;
    }
}
