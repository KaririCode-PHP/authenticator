<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\RefreshResult;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPair;

/**
 * Issues, rotates and revokes the tokens a successful login hands to a
 * client, and gives the edge the validator that checks them.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; JWTs and opaque tokens
 * implement it, and the verification layer receives either through
 * {@see accessTokenValidator()}.
 *
 * Spec v4.3.3: contract. A refused refresh is a result (Spec v4.3.3 §8);
 * revokeAll() covers every access and refresh token of the subject.
 *
 * Preconditions: issuePair() receives the identity of a successful login;
 * revoke() receives a token this issuer created.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: issuing and revoking may write to a store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Token\OpaqueTokens;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $tokens = new OpaqueTokens(new InMemoryOpaqueTokenStorage());
 * $pair = $tokens->issuePair($ana);
 *
 * $validator = $tokens->accessTokenValidator();
 * $access = new BearerToken($pair->accessToken->value);
 * assert($validator->validate($access)->claims['sub'] === 'u-42');
 *
 * $tokens->revokeAll('u-42');
 * assert(!$validator->validate($access)->valid);
 * ```
 *
 * References: ADR-006, ADR-008, ADR-010 rule 3, ADR-012.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-6
 *
 * @api
 */
interface TokenIssuer
{
    public function issuePair(Identity $identity): TokenPair;

    /** Exchanges a refresh token for a new pair; the presented one is retired. */
    public function refresh(#[\SensitiveParameter] string $refreshToken): RefreshResult;

    public function revoke(AuthToken $token): void;

    /** Revokes every token of the subject: log out everywhere, password change. */
    public function revokeAll(string $subject): void;

    /** The validator the verification layer uses for this issuer's access tokens, revocations included. */
    public function accessTokenValidator(): TokenValidator;
}
