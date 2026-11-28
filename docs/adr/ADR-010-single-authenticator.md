# ADR-010: One kariricode/authenticator — Merge of the Two Code Bases

## Status

Accepted — V4.2.0 (merge executed in the KC Authenticator chat)

## Date

2026-10-01

## Context

Two code bases are published as `kariricode/authenticator` in the same
namespace:

| | This package (protocol stack) | KC Authenticator chat |
|---|---|---|
| Role | verify credentials on incoming requests (HTTP, gRPC, WS) | log users in: credentials, MFA, sessions, token issuance |
| Size | 41 files | ~100 files |
| Identity | `Identity{subject, scheme, roles, scopes, claims}` = contract | `ValueObject\Identity{id, tenantId, email, roles, attributes, authenticatedAt}` |
| Errors | 8400–8499 | 7000–7299 (collides with Template 7000–7099 and CircuitBreaker 7100–7199) |
| Consumers | kariricode/contract (Identity was copied from here) | kariricode/authorization (`$identity->id`) |

Composer can install only one of them. The ecosystem (Authorization's
README, the contract's migration plan, the error-code registry) assumes a
single authenticator.

## Decision

**One package, two layers, one contract.**

```
kariricode/authenticator
├── verification layer (this code base): Contract, Credential, Extractor,
│   Validator (JwtValidator…), Identity, Result, Integration, Observability
└── login layer (KC Authenticator): Core (AuthenticationManager…), Provider,
    Security (hashing, lockout…), Token (issuance), Session, Mfa, Event,
    Attribute, Bridge
```

Merge rules (executed where the login code lives — handoff in
`docs/handoff/HANDOFF-4.2.0.md`):

1. **Identity:** one type, `Identity\Identity`, implementing
   `Contract\Security\Identity`. The login layer maps `id → subject`,
   `tenantId → claims['tid']`, `email → claims['email']`,
   `authenticatedAt → claims['auth_time']` (OIDC Core §2), `attributes →
   claims`. Its `ValueObject\Identity` is removed.
2. **Results:** the login layer's `ValueObject\AuthenticationResult` becomes
   `LoginResult` (and `AuthenticationStatus` → `LoginStatus`); this
   package's `Result\AuthenticationResult` stays the per-request result.
3. **JWT:** issuance stays in `Token/`; verification of every token goes
   through `JwtValidator` (RFC 8725 hardening, ADR-005) plus
   `RevocationCheckingValidator` fed by the login layer's blacklist and
   revocation nonce (ADR-008).
4. **Name clashes in `Contract/`:** the login layer's user lookup
   contract is renamed (`UserProvider`) so `IdentityProvider` keeps its
   meaning here (claims → identity).
5. **Error codes:** the package owns 8400–8599. The login layer's 7010–7109
   map 1:1 to 8500–8599 (7010 → 8500 … 7109 → 8599); 7110–7299 are released.
6. **Exceptions:** one root (`AuthenticatorException`); each concrete
   exception implements one contract family where one fits.

## Consequences

### Positive

- One install, one identity type, one JWT verifier, one error range with no
  collision.
- Tokens issued by the login layer are verified and revoked consistently at
  every edge.

### Negative

- The merge is a breaking release for users of the KC Authenticator code
  (identity fields, result names, error codes).
- It must be executed in the chat that holds the login code; until then the
  two code bases remain separate.

## Alternatives Considered

1. **Split with different names** (e.g. a separate edge package) — viable
   and cheaper, but the ecosystem already references one authenticator and
   both layers need the same Identity, tokens and revocation store.
2. **Keep both under the same name** — rejected: uninstallable together and
   a source of silent API confusion.

## References

- KC Authenticator chat (login layer), KC Contract chat (2.11.0), KC
  Authorization chat (consumer), KC Console (error-code registry)
- OpenID Connect Core 1.0 §2 (`sub`, `auth_time`) — https://openid.net/specs/openid-connect-core-1_0.html#IDToken
- Spec v4.3.3 §31 (coupling through the contract), §32 (versioning)
