# ADR-006: Continuous Observability by Decoration

## Status

Accepted — V4.1.0

## Date

2026-09-30

## Context

`composer.json` declared ARFA 1.3 Level 1, which requires P5 (Continuous
Observability), yet 4.0.0 emitted no signal at all: operators could not count
failures by reason, see which schemes are used or measure latency.
Authentication is also where attacks show up first (credential stuffing,
token forgery, replay).

### Prior Art

- **OpenTelemetry** — traces/metrics/logs; its error-handling principle says
  instrumentation must not throw into or alter the instrumented operation.
- **Decorator (GoF)** — add responsibilities without changing the decorated
  object.

## Decision

- `Contract\AuthenticationObserver::observe(AuthenticationResult, float)` —
  one call per attempt, after the decision.
- `Observability\ObservedAuthenticator` decorates any `Authenticator`: times
  the call with `hrtime()`, notifies observers, returns the **same** result.
  Observer throwables are discarded — telemetry can never authenticate or
  reject a request (the result is fixed before observers run).
- `Observability\AuthenticationMetrics` — an in-process observer (Entity with
  `public private(set)` counters): attempts, succeeded, `failed` (property
  hook), failures per reason, attempts per scheme, total duration. Labels are
  enum backing values, so cardinality is bounded.
- Traces, structured logs and export to kariricode/observability or
  OpenTelemetry are observers written by the application — no dependency here.

## Consequences

### Positive

- P5 hook without coupling the pipeline to a telemetry backend.
- `result.detail` (internal diagnostics) reaches logs, never clients.

### Negative

- Swallowed observer errors are invisible unless the observer reports them
  itself.
- `AuthenticationMetrics` is per process; aggregate in the backend.
- Continuous profiling (the fourth P5 signal, Spec V4.3 E-038) is a runtime
  concern outside this package.

## Alternatives Considered

1. **Log inside the pipeline (PSR-3)** — rejected: couples the core to one
   signal and one library.
2. **Events via kariricode/event-dispatcher** — possible as an observer;
   rejected as a hard dependency.

## References

- OpenTelemetry error handling — https://opentelemetry.io/docs/specs/otel/error-handling/
- OpenTelemetry metrics semantic conventions — https://opentelemetry.io/docs/specs/semconv/general/metrics/
- ARFA 1.3 — P5 (Continuous Observability); Spec V4.3 E-038
