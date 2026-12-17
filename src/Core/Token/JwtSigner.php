<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Token;

/**
 * Signs the JWTs the login layer issues and tells a validator how to check
 * them.
 *
 * ARFA 1.3 P2 (Explicit Dependency): the issuer receives a signer; the
 * signer holds the key and nothing else.
 *
 * Spec v4.3.3: contract. Verification is not the signer's: every token goes
 * through {@see \KaririCode\Authenticator\Core\Validator\JwtValidator} (ADR-010
 * rule 3), configured with {@see verificationKey()}.
 *
 * Preconditions: algorithm() is one of the JwtValidationPolicy algorithms;
 * keyId() is non-empty and identifies the key in the validator's key set.
 *
 * Thread-safety: implementations are immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $signature = $signer->sign($signingInput);           // raw JOSE bytes
 *     $keys = [$signer->keyId() => $signer->verificationKey()];
 *
 * References: ADR-010 rule 3, ADR-012; RFC 7515 §5.1.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-5.1
 *
 * @api
 */
interface JwtSigner
{
    /** The JOSE alg of the signatures. */
    public function algorithm(): string;

    /** The kid the tokens carry. */
    public function keyId(): string;

    /** The signature of $signingInput in its JOSE form (R‖S for ECDSA). */
    public function sign(string $signingInput): string;

    /** What a validator needs to check the signatures: the HMAC secret or the public key PEM. */
    public function verificationKey(): string;
}
