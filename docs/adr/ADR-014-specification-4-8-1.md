# ADR-014: Specification 4.8.1 — rules with fixed texts, typed failure data, instruction lanes

## Status

Accepted

## Date

2026-12-17

## Context

KaririCode Specification 4.8.1 asks of each component:

- **§8.4 (E-073, E-074).** One final class per failure, built only by its
  named constructors, behind a private constructor that fixes the code. Each
  named constructor states one rule in a fixed text and takes no part of it
  from its caller; what a handler needs is typed data; the failure is built
  at the line that found it. Rejected values stay out of messages (E-047).
- **§8.4 (E-075, E-076).** The family follows who can fix the failure, and a
  dependency's answer is never the caller's fault.
- **E-077.** Each inline override (`@var`, `@psalm-suppress`, a cast) is
  fixed at its source or names beside it the tool limitation it works around.
- **§13.4 (E-078).** A component on the request path declares instruction
  lanes and keeps a baseline that `composer perf-cachegrind` checks.
- **§18 (E-089), §19.8 (E-091).** Question names return `bool`; tests carry
  `#[Test]` and no `test` prefix.

6.0.0 broke several of these:

- `ConfigurationException::invalidPolicy()`, `invalidValue()`,
  `unusableSigningKey()` and `invalidApiKeyEntry()` took the text of the
  message from 37 call sites, and rejected values reached it: "lifetimes
  need …, 0 and 60 given", "Login provider "x" is not registered",
  "Signing key "k" must be …". `invalidClockSkew()`, `invalidUserEntry()` and
  `invalidRealm()` repeated the value or the user name.
- The message of `AuthenticationException` was the internal detail, with
  the token id ("Replayed JTI: …") or the rejected `alg`; its constructor was
  public. `LoginFailedException` named the provider in the message.
- `PasswordPolicy::invalid()`, `OpenSslJwtSigner::problem()` and
  `JwtTokens::refusal()` built failures outside the exception hierarchy.
- Three failures sit in a family that blames the caller for a dependency:
  `FailureReason::InternalError` (an `AuthenticationException`, answered 503),
  `LoginFailedException::providerFailed()` (8805) and
  `PasswordPolicyViolationException::breachCheckUnavailable()` (8892).
  `LoginFailedException::providerRejected()` (8801) is raised when a
  `SocialProvider` returns the identity of another provider: a defect of
  that provider's code.
- `src/` held 22 inline `@var` tags before a statement and 3
  `@psalm-suppress`; the request path had no instruction lane; 577 tests had
  the `test` prefix.

## Decision

1. **Configuration rules.** `ConfigurationException` has one named
   constructor per rule (`clockSkewOutOfRange()`, `secretTooShort()`,
   `wrongCurve()`, `policyOutsideRange()`, `emptyValue()`,
   `duplicateProvider()` and 22 more), each with a fixed text. A text may
   state a bound or a name from the component's own code, never a rejected
   value. The data is typed: `subject`, `setting`, `minimum`, `maximum`,
   `keyId`, `algorithm`, `curve`, `supported`, `provider` and `entry`. Every
   throw site uses the constructor of its rule. The codes do not change.
2. **Authentication failures.** The message of `AuthenticationException` is
   the fixed text of its `FailureReason`, the one `clientMessage()` returns.
   The internal detail moves to `$diagnostic`, escaped by `DiagnosticText`
   as before; a replayed token id is `$tokenId`, a rejected algorithm
   `$algorithm`. `forFailure()` builds the failure of any reason.
3. **Login failures.** `providerRejected()` and `providerFailed()` have fixed
   texts; the provider is `$provider`.
4. **Built where found.** `PasswordPolicy` and `OpenSslJwtSigner` throw at
   the line that found each fault; `JwtTokens::refusal()` returns the failed
   `RefreshResult` instead of an exception.
5. **Deprecated until 7.0.0 (§32.3).** The public constructor of
   `AuthenticationException` (private in 7.0.0), `AuthenticationException::
   expired()` and `fromReason()` (use `forFailure()`), and the seven
   configuration constructors that take a text or a rejected value. Each
   `@deprecated` tag names its replacement.
6. **What waits for 7.0.0.** Several codes per class:
   `AuthenticationException` carries the code of its reason (8410–8429),
   `ConfigurationException` 12 codes, `LoginFailedException` 5,
   `MfaFailedException` 2 and `PasswordPolicyViolationException` 3; 7.0.0
   gives each failure a class. The families move then too: `InternalError`,
   `providerFailed()` and `breachCheckUnavailable()` to `Runtime`,
   `providerRejected()` to `Configuration`. A minor release cannot do it: a
   class that implemented `Runtime` beside `Unauthenticated` would make every
   one of its failures a fault of the server. The edges already answer
   `InternalError` with 503 and UNAVAILABLE by its reason
   (`HttpAuthenticationMiddleware`, `GrpcAuthenticationInterceptor`).
   `ExceptionShapeTest` lists these deviations exactly, so a new one fails.
7. **Inline overrides.** Of the 22 `@var` tags, 16 are fixed at their
   source: the claims are read through checks of the array offset,
   `ClaimReader` or a typed helper; a loop replaces `array_find()` with an
   annotated result; `array_diff()` finds an unsupported algorithm; the
   `BasicValidator` verifier declares the claims it returns. Three
   `@var mixed` silenced nothing, as Psalm shows without them, and go. The
   two `@psalm-suppress DeprecatedInterface` were stale: the 4.x alias they
   covered went in 5.0.0. Three `@var` tags and one `@psalm-suppress` stay,
   each with the tool limitation beside it: a `foreach` variable PHP cannot
   type, the key type of a checked or decoded array, and Psalm's stub of
   `password_get_info()`.
8. **Instruction lanes.** `authenticator-jwt` validates 100 HS256 access
   tokens through `JwtValidator` per pass; `authenticator-pipeline`
   authenticates 100 PSR-7 requests with bearer tokens through
   `AuthenticationPipeline` (extractor, validator, identity provider). Both
   use a clock that does not move, read every result (E-094) and fail when a
   count differs from the expected one. `tools/quality/devkit-instructions.json`
   holds the baseline, instructions per steady pass on PHP 8.4.28:

   | Lane / mode | Baseline | 6.1.0, mean of 3 runs | 6.0.0, mean of 2 runs |
   |---|---|---|---|
   | authenticator-jwt / opcache | 8,846,900 | 8,845,531 | 8,873,499 |
   | authenticator-jwt / jit | 7,936,968 | 7,940,888 | 7,947,063 |
   | authenticator-pipeline / opcache | 10,386,398 | 10,384,125 | 10,420,996 |
   | authenticator-pipeline / jit | 9,030,429 | 9,027,795 | 9,031,675 |

   The runs used the same lanes against each version's sources, with
   `opcache.file_update_protection=0` (see Consequences): 6.1.0 counts 0.04%
   to 0.35% fewer instructions than 6.0.0.

## Consequences

- No caller value reaches a message of the package. A handler that parsed a
  message reads the typed data; messages are not part of the promise
  (§32.3).
- Logs that wrote `getMessage()` of an `AuthenticationException` now get the
  text of the reason; the detail they had is `$diagnostic`.
- Until 7.0.0 splits it, `ConfigurationException` has 40 public methods and
  `AuthenticationException` 11, over the soft budget of 10 that
  `kcode complexity` warns about (§13).
- A `BasicValidator` verifier that returns something other than claims or
  null is now a type error for PHPStan and Psalm in the caller's code; at run
  time it is still refused as invalid credentials.
- **Devkit 1.9.0.** `kcode perf:cachegrind` passes `-d` flags for OPcache but
  leaves `opcache.file_update_protection` at its default of 2 seconds, under
  which OPcache does not cache a file younger than that. With the default,
  the first lane of a run (authenticator-jwt with OPcache) counted about
  240,000 instructions more in some runs: five runs of 6.1.0 counted about
  8,850,000 twice and about 9,090,000 three times, and three runs of 6.0.0
  about 9,110,000 each, against 8,873,499 with the flag below. With
  `PHP_INI_SCAN_DIR` pointing at a file that sets
  `opcache.file_update_protection=0`, the three runs of 6.1.0 stayed within
  0.12% of one another on every lane. Until Devkit sets the flag, run the
  lanes that way: `PHP_INI_SCAN_DIR=<dir> composer perf-cachegrind`.

## Alternatives Considered

- **Keep the text-taking constructors without deprecating them.** Rejected:
  the callers would keep writing the messages (E-073), and rejected values
  would keep reaching them (E-047).
- **One class per failure now.** Rejected: it changes what a `catch` block
  of 6.x receives, so it is a major release (§32.3).
- **Implement `Runtime` beside `Unauthenticated`.** Rejected: an edge would
  read every authentication failure of the class as a fault of the server.

## ARFA 1.3

P5 (Continuous Observability): the codes stay stable, and the data a
handler or a log needs is typed instead of written into a message.

## References

- KaririCode Specification 4.8.1 §8.4, §13.4, §13.5, §18, §19.8, §32.3;
  errata E-047, E-073 … E-078, E-089, E-091, E-093, E-094.
- ADR-009, ADR-012, ADR-013.
- RFC 7519 §4.1.3 (audience), RFC 8725 §3.8–§3.9.
