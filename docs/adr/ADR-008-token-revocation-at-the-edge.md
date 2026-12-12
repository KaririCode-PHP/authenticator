# ADR-008: Token Revocation at the Edge

## Status

Accepted — V4.2.0

## Date

2026-10-01

## Context

The login layer (the KC Authenticator code base, ADR-010) revokes tokens:
logout, password change and "log out everywhere" write a JTI blacklist and a
per-subject revocation cut-off, and its ADR-003 makes `jti` mandatory for
that reason. Until 4.1.0 the verification layer only knew the
`ReplayGuard` (one-time use of a `jti`), so a revoked but unexpired token was
still accepted until `exp`.

### Prior Art

- **RFC 7009** — OAuth 2.0 token revocation (the issuer side).
- **RFC 7662** — token introspection: resource servers ask the issuer.
- Short-lived access tokens plus a denylist is the common compromise when
  introspection on every call is too expensive.

## Decision

- `Contract\RevocationList::isRevoked(string $tokenId, string $subject, int $issuedAt): bool`
  — answers both forms of revocation the issuer keeps: by `jti`, and every
  token of a subject issued before a cut-off (`iat`).
- `Validator\RevocationCheckingValidator` decorates any `TokenValidator`. It
  runs after the inner validator succeeded, so only verified claims reach the
  list; it needs `jti`, `sub` and `iat` and otherwise fails as
  `MalformedCredential`. A revoked token fails as `FailureReason::Revoked`
  (8426).
- The list is a collaborator, not part of `JwtValidator`, which keeps its
  four-parameter constructor (Spec v4.3.3 §13).
- An exception from the list propagates to the pipeline, which fails closed
  (`InternalError`, 503).

```php
use KaririCode\Authenticator\Validator\JwtValidator;
use KaririCode\Authenticator\Validator\RevocationCheckingValidator;

$validator = new RevocationCheckingValidator(
    new JwtValidator(['default' => $issuerKeyPem], $policy),
    $revocationList,            // backed by the issuer's store (Redis, DB)
);
```

## Consequences

### Positive

- Logout and password change take effect at every resource server that
  shares the issuer's store, not only after `exp`.
- Works for any validator whose claims carry `jti`/`sub`/`iat`.

### Negative

- One store lookup per authenticated request; keep access tokens short-lived
  and the store close (Redis).
- Tokens without `jti` or `iat` are rejected once the decorator is used.

## Alternatives Considered

1. **Introspection (RFC 7662) on every call** — rejected as the default:
   network round trip per request; can still be implemented behind
   `RevocationList`.
2. **Reuse `ReplayGuard`** — rejected: replay protection consumes a `jti`,
   revocation only reads; mixing them breaks multi-use bearer tokens.

## References

- RFC 7009 — https://www.rfc-editor.org/rfc/rfc7009
- RFC 7662 — https://www.rfc-editor.org/rfc/rfc7662
- RFC 7519 §4.1.2, §4.1.6, §4.1.7 — https://www.rfc-editor.org/rfc/rfc7519
- ARFA 1.3 — P4; Spec v4.3.3 §8.3 (fail closed), §13
