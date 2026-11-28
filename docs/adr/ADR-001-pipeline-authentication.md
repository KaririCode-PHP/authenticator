# ADR-001: Pipeline-Based Authentication

## Status

Accepted — V4.0.0 · Revised V4.1.0 (breaking)

## Date

2026-03-03 · revised 2026-09-30

## Context

Every protocol adapter (PSR-15 middleware, gRPC interceptor, WebSocket
handshake) needs the same decision: *who is calling, and can we prove it?*
Mixing credential parsing, cryptographic verification and user lookup in one
class makes each concern impossible to replace or test alone.

### Prior Art

- **Symfony Security** — authenticators return a `Passport` (credentials +
  user badge) checked by listeners; failures are exceptions.
- **Spring Security** — `AuthenticationConverter` (extraction) →
  `AuthenticationManager`/providers (validation) → `Authentication`.
- **ASP.NET Core** — authentication handlers produce an
  `AuthenticateResult` (success/fail/no-result) instead of throwing.

## Decision

Three contracts composed by `AuthenticationPipeline`:

```
source ──▶ CredentialExtractor ──▶ TokenValidator ──▶ IdentityProvider ──▶ AuthenticationResult
           (protocol-aware)        (crypto, claims)    (claims → Identity)
```

- Expected outcomes are **results, not exceptions** (Spec V4.3 §8):
  `AuthenticationResult` carries `authenticated`, `identity` (never null —
  `AnonymousIdentity` on failure), `reason`, `detail` and `scheme`.
- **Fail closed** (Spec V4.3 §8.3): a throwable in any stage becomes
  `FailureReason::InternalError` (HTTP 503, gRPC UNAVAILABLE), never an
  identity.
- Callers that prefer exceptions use `$result->requireIdentity()`, which
  throws `AuthenticationException` with the reason's code (8410–8429).

### Revision 4.1.0

1. **Scheme propagation (breaking).** `IdentityProvider::resolve()` now
   receives the scheme of the credential that was validated:
   `resolve(array $claims, AuthenticationScheme $scheme)`. In 4.0.0
   `ClaimsIdentityProvider` stamped a scheme fixed at construction, so in a
   multi-scheme chain a JWT identity could be labelled `ClientCert` — enough to
   pass an "mTLS only" policy. The constructor parameter `scheme:` was removed.
2. **Every stage is guarded.** 4.0.0 wrapped validation and resolution but not
   extraction; an extractor exception escaped the pipeline.
3. `AuthenticationResult` gained `scheme` (the presented credential's scheme,
   null when none) — adapters use it to choose the WWW-Authenticate challenge.
4. `requireIdentity()` connects the previously orphaned
   `AuthenticationException` to the result API.

## Consequences

### Positive

- Each stage is replaceable and unit-testable; adapters stay thin.
- No path turns an error into a successful authentication.
- Scheme-based authorization rules can rely on `Identity::$scheme`.

### Negative

- Breaking for custom `IdentityProvider` implementations (one extra
  parameter).
- `InternalError` hides the root cause from clients by design; operators need
  the `detail` string or an observer (ADR-006).

## Alternatives Considered

1. **Exceptions for failures** — rejected: authentication failure is an
   expected outcome (Spec V4.3 §8, "exceptions for control flow" antipattern).
2. **Provider reads the scheme from claims** — rejected: claims come from the
   token; the scheme is a fact about the transport the pipeline already knows.

## References

- Spec V4.3 §8 (error strategy), §8.3 (fail closed)
- RFC 9110 §11 — HTTP Authentication — https://www.rfc-editor.org/rfc/rfc9110#section-11
- ASP.NET Core AuthenticateResult — https://learn.microsoft.com/aspnet/core/security/authentication/
- ARFA 1.3 — P2 (Reactive Flow Composition), P4 (Protocol Agnosticism)
