# ADR-004: JWT ECDSA Algorithm Support

## Status

Accepted — V4.0.0 · Revised V4.1.0

## Date

2026-03-03 · revised 2026-09-30

## Context

ES256/384/512 give RSA-equivalent security with much smaller keys and
signatures (64/96/132 bytes vs 256 for RS256) and are the default in many
identity providers. JWS encodes ECDSA signatures as the fixed-length
concatenation R || S (RFC 7518 §3.4); OpenSSL verifies the DER encoding
`SEQUENCE { INTEGER r, INTEGER s }` (X.690).

| Algorithm | Curve | R/S length | Security bits |
|---|---|---|---|
| ES256 | P-256 (`prime256v1`) | 32 bytes | 128 |
| ES384 | P-384 (`secp384r1`) | 48 bytes | 192 |
| ES512 | P-521 (`secp521r1`) | 66 bytes | 256 |

## Decision

Verify ECDSA with ext-openssl after converting R || S to DER inside
`JwtValidator` (≈40 lines; no JOSE library dependency):

1. reject signatures whose length is not exactly `2 × component length`;
2. strip leading zero bytes, prepend 0x00 when the high bit is set (positive
   INTEGER);
3. encode lengths in DER short form below 128 bytes and **long form**
   otherwise (X.690 §8.1.3);
4. since 4.1.0, verify that the configured key is an EC key on the
   algorithm's curve before calling `openssl_verify()` (ADR-005).

### Revision 4.1.0 — errata

- **ES512 never verified in 4.0.0.** A P-521 SEQUENCE is about 136 bytes; the
  4.0.0 encoder always wrote a one-byte short-form length, which OpenSSL reads
  as "long form, N length bytes", so every ES512 token failed. Fixed with a
  DER length encoder; ES256/384/512 round trips run against real OpenSSL keys
  in `JwtValidatorEcdsaTest`.
- **"No signature malleability" was wrong.** ECDSA signatures are malleable
  by nature: (r, s) and (r, n − s) both verify. Converting the encoding does
  not change that. It is harmless here because replay detection keys on `jti`,
  never on the signature bytes. Non-canonical base64url encodings are now
  rejected so each token has a single string form.

## Consequences

### Positive

- ECDSA without a runtime dependency beyond ext-openssl.
- Curve binding prevents using a key with the wrong algorithm.

### Negative

- The DER conversion is custom code — covered by round-trip and tamper tests
  on all three curves.

## Alternatives Considered

1. **web-token/jwt-framework or lcobucci/jwt** — rejected: large dependency
   trees for the verification subset needed here (Principle 16, zero external
   dependencies for business logic).
2. **Reject ES512** — rejected: some identity providers default to it.

## References

- RFC 7518 §3.4 — https://www.rfc-editor.org/rfc/rfc7518#section-3.4
- ITU-T X.690 §8.1.3 (length octets) — https://www.itu.int/rec/T-REC-X.690
- SEC 1 v2 §4.1.4 (ECDSA verification) — https://www.secg.org/sec1-v2.pdf
- ARFA 1.3 — P4 (Protocol Agnosticism)
