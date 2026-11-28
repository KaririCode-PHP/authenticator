# ADR-009: Alignment with kariricode/contract 2.11.0

## Status

Accepted — V4.2.0

## Date

2026-10-01

## Context

kariricode/contract 2.11.0 (KC Contract chat, its ADR-005) promoted shared
types so components stop depending on each other (Spec v4.3.3 §31):
`Security\Identity` — copied from this package, member for member —,
`Context\ContextStorage`, and the exception families. Its migration plan
asks the authenticator to implement `Security\Identity`, publish the
authenticated identity in `ContextStorage`, and give every exception one
family. The contract also decided that clocks stay on PSR-20.

## Decision

| Topic | Decision |
|---|---|
| Identity | `Identity` and `AnonymousIdentity` implement `KaririCode\Contract\Security\Identity` through the local `Contract\Identity`, now `@deprecated` and empty (`extends` the contract) until 5.0.0. Consumers type against the contract. |
| Contract semantics | `claim()` returns a present `null` claim as `null` (not the default); duplicate roles/scopes are dropped on construction — both asserted by the contract's own `IdentityTest`. |
| Context | `Integration\ContextPublishingAuthenticator` decorates any `Authenticator` and calls `store(Identity::class, $identity)` after every attempt — anonymous included, so readers never get null. The runtime clears the context. |
| Exceptions | `AuthenticatorException` implements `Exception\ExceptionInterface`; `ConfigurationException` implements `Exception\Configuration` (500 at the edge). |
| 401 | No family maps to 401 (nor to Authorization's 403): `AuthenticationException` stays on the root only. Proposal sent to the contract: an `Unauthenticated` family (401) and a `Forbidden` family (403). The package's adapters already answer 401 themselves. |
| Clock | PSR-20 stays (`psr/clock`), as the contract decided. |
| Dependency | `require kariricode/contract ^2.11`. 2.11.0 is not on Packagist yet: until it is, add it as a VCS/path repository, as Authorization does for this package. |

## Consequences

### Positive

- Authorization, router guards and GraphQL/gRPC/WS resolvers can drop any
  dependency on this package and type against the contract.
- The edge maps configuration failures by family.

### Negative

- `composer install` from Packagist fails until contract 2.11.0 is
  published.
- `AuthenticationException` reaching a generic edge maps to 500 until the
  contract adds a 401 family.

## Alternatives Considered

1. **Implement `Protocol` (400) or `Validation` (422) for authentication
   failures** — rejected: RFC 9110 §15.5.2 requires 401 for missing or
   invalid credentials.
2. **Keep the local interface as the primary type** — rejected: two
   identical interfaces are exactly the duplication the contract removes.

## References

- kariricode/contract 2.11.0, ADR-005 (Identity, ContextStorage, exception families)
- Spec v4.3.3 §8.4, §12, §31
- RFC 9110 §15.5.2 (401) — https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2
- PSR-20 — https://www.php-fig.org/psr/psr-20/
