# ADR-013: The login and authentication failures join the families of kariricode/contract 2.14

## Status

Accepted

## Date

2026-12-12

## Context

ADR-009 left `AuthenticationException` and the login failures on the root
`ExceptionInterface` only, because no kariricode/contract 2.11 family mapped
to 401, 423 or 429, and asked the contract for an `Unauthenticated` family.

[KaririCode Specification ADR-001](https://github.com/KaririCode-PHP/specification/blob/main/adr/ADR-001-protocol-agnostic-error-model.md)
then classified every failure once, and kariricode/contract 2.14 added
`Unauthenticated` (401 with a challenge, gRPC UNAUTHENTICATED) and
`ResourceExhausted` (429 with Retry-After, gRPC RESOURCE_EXHAUSTED, a retry
after the delay). A Throwable without a family is a fault of the server for
every edge: thrown out of a controller, a failed login answered 500 and
"The server could not complete the request.", and was reported as a defect.

## Decision

- `AuthenticationException`, `LoginFailedException`, `MfaFailedException`,
  `TokenRevokedException` and `AccountLockedException` implement
  `Unauthenticated`.
- `AccountLockedException` answers like any refused login: a distinct status
  would tell the caller that the account exists and is locked (OWASP
  Authentication Cheat Sheet, account enumeration). The unlock instant stays
  on the exception for the application.
- `RateLimitExceededException` implements `ResourceExhausted`; its
  `retryAfterSeconds` (at least 1) is the interface's property.
- `PasswordPolicyViolationException` (Validation) and `ConfigurationException`
  (Configuration) keep their families.
- Codes, messages and factories do not change. kariricode/contract
  `^2.14.1`.

## Consequences

- An edge that encodes failures by category (kariricode/http's
  `ProblemDetailsMiddleware`, kariricode/grpc's `UnaryHandler`) answers a
  refused login with 401 and a throttled one with 429, and does not report
  them as defects.
- The edge shows the generic text of the category, not the message: the
  messages name reasons a caller should not learn.
- `ResourceExhausted` extends `Runtime`, so a `catch (Runtime)` now also
  catches `RateLimitExceededException`.
- `HttpAuthenticationMiddleware` and the results (`LoginResult`) are
  unchanged: they already answer 401 and 503 themselves.

## Alternatives Considered

- **Keep the root only.** Rejected: every edge would answer a refused login
  as a fault of the server.
- **`AccountLockedException` as ResourceExhausted, with the lock as the
  delay.** Rejected: a permanent lock has no delay, and a 429 for one account
  tells an attacker which accounts exist.
- **`PermissionDenied` for a locked account.** Rejected: the caller is not
  authenticated at all, so it is not a matter of permission.

## References

- KaririCode Specification ADR-001; kariricode/contract ADR-011.
- RFC 9110 §15.5.2 (401), RFC 6585 §4 (429).
- OWASP Authentication Cheat Sheet: authentication responses and account
  enumeration.
- ADR-009, ADR-012.
