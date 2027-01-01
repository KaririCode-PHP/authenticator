# ADR-017: A `file://` Path Is Never an HMAC Secret

## Status

Accepted — V7.2.1

## Date

2026-12-28

## Context

ADR-005 binds each algorithm to its kind of key: HS* never accepts PEM text, so
the text of a public key cannot pass as an HMAC secret when an allowlist names
algorithms of both families (RFC 8725 §3.1).

OpenSSL also takes a key as a `file://` path, and `JwtValidator` hands it the
configured text. A path was therefore a working RS* or ES* key, and its text
passed the check for HS*, which looked for PEM text only. A path is not a
secret: deployment files, images and error messages show it.

## Decision

- `JwtValidator` refuses every HS* token when the configured key starts with
  `file://`, whatever the allowlist says and whether or not the file exists or
  can be read. Validation stays free of file access for HS*, and the answer does
  not change while a key file is being replaced.
- RS* and ES* keys may still be given as a path.
- This is an exception to the compatibility promise (KaririCode Specification
  4.11.0 §32.3), which does not let an `@api` element narrow what it accepts
  within a major version and makes no exception for security. It does not wait
  for 8.0, because until then a token could be signed with a text that is not
  secret. The README names it under Compatibility.

## Consequences

- An application that gave the path of a file with its HMAC secret, and believed
  that the library reads it, has signed with the path until now. After the update
  its tokens are refused, with the reason in the detail of the result. It passes
  the content of the file instead, and its users log in again.
- `HmacJwtSigner` does not change: it signs with the text it is given, as it does
  for PEM text.

## Amendment: the signer refuses it too (8.0.0, 2027-01-01)

`HmacJwtSigner`, and `RetiredKey` for HS*, refuse PEM text and a `file://` path with
`UnusableSigningKeyException` (8883). What they signed was refused by every
`JwtValidator`, so a wrong configuration showed at the first request, and now it
shows at the start. `JwtValidationPolicy::isHmacSecret()` is the one rule for the
three. It narrows what two `@api` constructors accept, so it came with a major
version.

## Alternatives Considered

- **Refuse only a path from which OpenSSL reads a public key.** Rejected: the
  answer would depend on the file being there at that moment, and each HS*
  validation would read it.
- **Refuse it only when the allowlist also names RS* or ES*.** Rejected: a path is
  as easy to guess when HS* is alone.
- **Read the secret from the file.** Rejected: where a secret is stored is the
  application's decision, and the same text would mean two things.

## ARFA 1.3

P1 (Immutable State Transformation): the check is a pure function of the
configured text.

## References

- ADR-005 (decision 1, the binding of keys and algorithms).
- KaririCode Specification 4.11.0 §24.2 (a fault in a security path ends in
  deny) and §32.3 (the compatibility promise).
- RFC 8725 §2.1, §3.1; OWASP ASVS 5.0.0, V9.1.2; CWE-347.
