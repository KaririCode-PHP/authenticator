# ADR-003: Identity Contract with PHP 8.4 Interface Properties

## Status

Accepted — V4.0.0 · Revised V4.1.0

## Date

2026-03-03 · revised 2026-09-30

## Context

Handlers, authorization engines and loggers need the caller's subject, roles,
scopes and claims whether or not the request was authenticated. A nullable
identity forces null checks at every call site.

### Prior Art

- **OpenID Connect** — `sub` identifies the principal; roles/scopes travel as
  claims.
- **Null Object pattern** — a do-nothing implementation instead of null.

## Decision

`Contract\Identity` declares get-only interface properties (PHP 8.4
property hooks RFC) plus role/scope queries:

```php
interface Identity
{
    public string $subject { get; }
    public array $roles { get; }     // list<string>
    public array $scopes { get; }    // list<string>
    public array $claims { get; }    // array<string, mixed>
    public function hasAnyRole(string ...$roles): bool;
    public function hasAllScopes(string ...$scopes): bool;
    // hasRole, hasScope, claim, isAnonymous
}
```

- `Identity` (value object) adds `AuthenticationScheme $scheme` — the scheme of
  the credential that was validated (ADR-001 revision).
- `AnonymousIdentity` is a null object: every check answers false, except
  `hasAllScopes()` with no arguments, which is vacuously true on any identity.
  Guard authorization with `isAnonymous()`.

### Revision 4.1.0

- `hasAnyRole()`/`hasAllScopes()` use PHP 8.4 `array_any()`/`array_all()`
  (Spec §28).
- **Erratum:** `AnonymousIdentity` was described as a "stateless singleton";
  it is a null object with constant fields, instantiated where needed.
- `ClaimsIdentityProvider` drops empty strings from roles/scopes and splits
  the OAuth `scope` claim (RFC 8693 §4.2) when no scopes array is present.

## Consequences

### Positive

- One type everywhere; no null checks.
- `scheme` enables scheme-aware policies ("mTLS only").

### Negative

- `Identity` keeps five constructor parameters (its fields), above the
  Spec V4.3 §13 budget of four; call sites use named arguments. Grouping
  roles/scopes into a value object would break the public API.
- `scheme` is on the concrete class, not the contract.

## Alternatives Considered

1. **Nullable identity** — rejected: pushes null checks to every consumer.
2. **Scheme on the contract** — deferred to Contract V4 consolidation.

## References

- PHP RFC: Property Hooks — https://wiki.php.net/rfc/property-hooks
- OpenID Connect Core §5.1 — https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
- RFC 8693 §4.2 (scope claim) — https://www.rfc-editor.org/rfc/rfc8693#section-4.2
- ARFA 1.3 — P1 (Immutable State Transformation)
