# ADR-007: Protocol Adapter Responses and Trust Boundaries

## Status

Accepted — V4.1.0 (breaking)

## Date

2026-09-30

## Context

The adapters are where results become protocol responses and where identity
leaves the authenticator. In 4.0.0:

- `GrpcAuthenticationInterceptor` did not implement kariricode/grpc's
  `Interceptor` contract, so `InterceptorPipeline::pipe(Interceptor)` could
  not register it;
- in optional mode it forwarded client-sent `x-identity-subject` /
  `x-identity-claims` metadata, which handlers read as the authenticated
  identity (spoofing);
- `HttpAuthenticationMiddleware` always answered 401 (ignoring the 503 of
  internal errors), hard-coded kariricode/http classes as fallback and threw a
  generic `\RuntimeException` when neither was available;
- optional mode let requests with *invalid* credentials through as anonymous.

### Prior Art

- **PSR-15 + PSR-17** — middleware that creates responses receives a
  response factory.
- **RFC 9110 §11.6.1** — a 401 MUST carry a WWW-Authenticate challenge.
- **RFC 6750 §3/§3.1** — `error="invalid_token"` when a token was presented;
  no error code when none was.
- **gRPC status codes** — UNAUTHENTICATED (16) vs UNAVAILABLE (14).

## Decision

**HTTP.** `HttpAuthenticationMiddleware(Authenticator, ResponseFactoryInterface,
optional = false, realm = 'api')`:

| Outcome | Response |
|---|---|
| authenticated | next handler (`identity`, `auth_result` attributes) |
| no credential, optional | next handler, anonymous |
| InternalError | 503, no challenge |
| failed Basic | 401 `Basic realm="…", charset="UTF-8"` |
| no credential | 401 `Bearer realm="…"` |
| any other failure (optional or not) | 401 `Bearer realm="…", error="invalid_token"` |

Bodies are JSON with the vague client message; `Cache-Control: no-store`.
The realm is validated at construction (8407).

**gRPC.** `GrpcAuthenticationInterceptor implements KaririCode\Grpc\Contract\Interceptor`.
It removes `x-identity-subject` and `x-identity-claims` from incoming metadata
before anything else, then adds them only after successful authentication.
Optional mode admits calls with no credential only. InternalError →
UNAVAILABLE, other failures → UNAUTHENTICATED.

## Consequences

### Positive

- Handlers can trust identity attributes/metadata: only the adapter writes
  them.
- Registrable in the real gRPC pipeline (verified against kariricode/grpc
  4.0 sources); works with any PSR-17 implementation.

### Negative

- Breaking: the middleware requires a PSR-17 factory; optional mode rejects
  invalid credentials.
- Loading the interceptor requires kariricode/grpc (not on Packagist yet; the
  test suite uses an API mirror in `tests/Stubs/Grpc`).

## Alternatives Considered

1. **Keep the kariricode/http fallback** — rejected: hidden coupling, late
   failure, generic exception.
2. **Namespace the identity metadata instead of stripping** — rejected: any
   name a handler trusts must be unforgeable, which only stripping guarantees.

## References

- PSR-15 — https://www.php-fig.org/psr/psr-15/ · PSR-17 — https://www.php-fig.org/psr/psr-17/
- RFC 9110 §11.6.1, §15.5.2 — https://www.rfc-editor.org/rfc/rfc9110
- RFC 6750 §3 — https://www.rfc-editor.org/rfc/rfc6750#section-3
- RFC 7617 §2.1 — https://www.rfc-editor.org/rfc/rfc7617#section-2.1
- gRPC status codes — https://grpc.io/docs/guides/status-codes/
- ARFA 1.3 — P4 (Protocol Agnosticism); Spec V4.3 §20 (fail closed)
