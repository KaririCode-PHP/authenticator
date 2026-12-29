<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Exception\InvalidValueException;
use KaririCode\Authenticator\Exception\UnusableSigningKeyException;
use KaririCode\Authenticator\ValueObject\AuthToken;
use KaririCode\Authenticator\ValueObject\TokenPolicy;
use Psr\Clock\ClockInterface;

/**
 * Issues the login layer's JWTs and builds the validator that checks them.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the signer and the clock are injected;
 * the issuer adds the registered claims and the explicit type.
 *
 * Spec v4.3.3: final service. Each token type has its own typ header (an
 * access token is at+jwt, RFC 9068), and {@see validator()} demands it, with
 * the signer's key and algorithm, the issuer and the audience: a token
 * minted for one purpose fails every other validator (RFC 8725 §3.11).
 * Every token carries iss, aud, sub, iat, nbf, exp and a random jti. To
 * replace the signing key, pass the new signer and list the old key in
 * $retiredKeys: tokens it signed stay valid until they expire. Leave a
 * compromised key out, and every token it signed fails at once.
 *
 * Preconditions: issuer and audience are non-empty; each key has a kid of its
 * own; lifetimes are 1 s to
 * 30 days; private claims never override the registered ones.
 *
 * Thread-safety: immutable.
 *
 * Side effects: reads the clock and the CSPRNG.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
 * use KaririCode\Authenticator\Core\Token\JwtIssuer;
 * use KaririCode\Authenticator\Enum\TokenType;
 *
 * $signer = new HmacJwtSigner(random_bytes(32));
 * $issuer = new JwtIssuer($signer, 'https://auth.example.com', 'orders-api');
 *
 * $token = $issuer->issue(TokenType::PasswordReset, 'u-42', [], 3600);
 * $bearer = new BearerToken($token->value);
 *
 * assert($issuer->validator(TokenType::PasswordReset)->validate($bearer)->valid);
 * assert(!$issuer->validator(TokenType::Jwt)->validate($bearer)->valid);   // wrong "typ"
 * ```
 *
 * References: ADR-005, ADR-010 rule 3, ADR-012, ADR-016; RFC 7519 §4.1; RFC 8725
 * §3.8–§3.11; RFC 9068 §2.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8725#section-3.11
 *
 * @api
 */
final readonly class JwtIssuer
{
    /**
     * @param list<RetiredKey> $retiredKeys Keys that signed before $signer and still verify; drop each one after the longest token lifetime
     */
    public function __construct(
        private JwtSigner $signer,
        private string $issuer,
        private string $audience,
        private ?ClockInterface $clock = null,
        private array $retiredKeys = [],
    ) {
        if ($issuer === '') {
            throw InvalidValueException::empty(subject: 'JwtIssuer', setting: 'issuer (RFC 8725 §3.8)');
        }

        if ($audience === '') {
            throw InvalidValueException::empty(subject: 'JwtIssuer', setting: 'audience (RFC 8725 §3.9)');
        }

        $keyIds = [$signer->keyId(), ...array_map(static fn(RetiredKey $key): string => $key->keyId, $retiredKeys)];
        if (count(array_unique($keyIds)) !== count($keyIds)) {
            throw UnusableSigningKeyException::duplicateKeyId($signer->algorithm());
        }
    }

    /**
     * @param array<string, mixed> $claims Private claims; the registered ones are the issuer's
     */
    public function issue(TokenType $type, string $subject, array $claims, int $lifetimeSeconds): AuthToken
    {
        $typ = $type->jwtType() ?? throw InvalidValueException::notAJwt();
        if ($lifetimeSeconds < 1 || $lifetimeSeconds > TokenPolicy::MAX_LIFETIME_SECONDS) {
            throw InvalidValueException::outsideRange(subject: 'JwtIssuer', setting: 'lifetime (s)', minimum: 1, maximum: TokenPolicy::MAX_LIFETIME_SECONDS);
        }

        $now = ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
        $jti = bin2hex(random_bytes(16));
        $header = ['alg' => $this->signer->algorithm(), 'typ' => $typ, 'kid' => $this->signer->keyId()];
        $registered = ['iss' => $this->issuer, 'aud' => $this->audience, 'sub' => $subject, 'iat' => $now, 'nbf' => $now, 'exp' => $now + $lifetimeSeconds, 'jti' => $jti];
        $signingInput = self::segment($header) . '.' . self::segment([...$claims, ...$registered]);

        return new AuthToken(
            value: $signingInput . '.' . Base64Url::encode($this->signer->sign($signingInput)),
            type: $type,
            expiresAt: new \DateTimeImmutable('@' . ($now + $lifetimeSeconds)),
            jti: $jti,
        );
    }

    /** A validator for tokens of $type this issuer signed: its keys (the retired ones included), their algorithms, issuer, audience and typ. */
    public function validator(TokenType $type, ?ReplayGuard $replayGuard = null): JwtValidator
    {
        $keys = [$this->signer->keyId() => $this->signer->verificationKey()];
        $algorithms = [$this->signer->algorithm()];
        foreach ($this->retiredKeys as $retired) {
            $keys[$retired->keyId] = $retired->verificationKey;
            $algorithms[] = $retired->algorithm;
        }

        return new JwtValidator(
            keys: $keys,
            policy: new JwtValidationPolicy(
                allowedAlgorithms: array_values(array_unique($algorithms)),
                issuer: $this->issuer,
                audiences: [$this->audience],
                tokenType: $type->jwtType() ?? throw InvalidValueException::notAJwt(),
            ),
            replayGuard: $replayGuard,
            clock: $this->clock,
        );
    }

    /**
     * @param array<string, mixed> $value
     */
    private static function segment(array $value): string
    {
        return Base64Url::encode(json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}
