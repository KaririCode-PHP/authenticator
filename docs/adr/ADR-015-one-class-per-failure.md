# ADR-015: One class per failure, categories for the catch, names of the domain

## Status

Accepted

## Date

2026-12-17

## Context

ADR-014 brought 6.1.0 to KaririCode Specification 4.8.1 with what a minor
release could change, and left the rest for 7.0.0:

- **Several codes per class (§8.4, E-073, E-074).** `AuthenticationException`
  carried the code of its `FailureReason` (8410–8426), `ConfigurationException`
  12 codes, `LoginFailedException` 5, `MfaFailedException` 2,
  `AccountLockedException` 2 and `PasswordPolicyViolationException` 3.
  `ExceptionShapeTest` listed them as deviations.
- **Families (§8.4, E-075, E-076).** Three failures of a dependency sat in a
  family that blamed the caller: `FailureReason::InternalError`,
  `LoginFailedException::providerFailed()` (8805) and
  `PasswordPolicyViolationException::breachCheckUnavailable()` (8892). A
  social provider that answers with the identity of another provider (8801)
  was a refused login, though it is a defect of that provider.
- **Deprecated members (§32.3).** The public constructor of
  `AuthenticationException`, `AuthenticationException::expired()` and
  `fromReason()`, and the seven configuration constructors that took a text
  or a rejected value.
- **Names (§16.0, E-089).** `Integration\PsrAuditLogger` named the standard it
  uses, not what it is: the audit trail of logins. `providerRejected()`
  named a refusal for what is a foreign identity. Two classes kept their
  code under a name of their own (`TokenRevokedException::REFRESH_REUSE`,
  `RateLimitExceededException::LOGIN`) and took it as a constructor
  argument.

## Decision

1. **One final class per code.** Each class has a private constructor that
   fixes its code in `CODE` and named constructors that state their rules
   in fixed texts; what a handler needs is typed data on the class.
   - 8400–8407 and 8880–8883: `NoSigningKeysException`,
     `InvalidSigningKeyException`, `UnsupportedSigningAlgorithmException`,
     `EmptyAlgorithmAllowlistException`, `InvalidClockSkewException`,
     `InvalidApiKeyEntryException`, `InvalidUserEntryException`,
     `InvalidRealmException`, `ProviderNotRegisteredException`,
     `InvalidPolicyException`, `InvalidValueException` and
     `UnusableSigningKeyException`.
   - 8410–8426: one class per `FailureReason`, from
     `MissingCredentialException` to `RevokedCredentialException`, each
     built by `detected()`; `ReplayDetectedException::forToken()` keeps the
     token id in `$tokenId` and `UnsupportedTokenAlgorithmException::named()`
     the algorithm in `$algorithm`.
   - 8800–8805: `LoginDeniedException`, `ForeignIdentityException`,
     `AccountNotFoundException`, `LoginContextExpiredException` and
     `LoginProviderFailedException`; 8810–8811:
     `AccountTemporarilyLockedException` and
     `AccountPermanentlyLockedException`; 8860 and 8864:
     `InvalidMfaCodeException` and `MfaNotEnrolledException`; 8890–8892:
     `PasswordPolicyViolationException`, `BreachedPasswordException` and
     `BreachCheckUnavailableException`.
   - `TokenRevokedException` and `RateLimitExceededException` name their
     code `CODE` and fix it in their constructors.
2. **Categories for the catch.** Six abstract classes group the classes of
   a block, so one `catch` still takes them all and reads what they share:
   `AuthenticationException` (`$reason`, `$diagnostic`, `clientMessage()`,
   `httpStatusCode()` and `forFailure()`, which builds the class of a reason
   known only at run time), `ConfigurationException`,
   `LoginFailedException`, `AccountLockedException` (`$lockedUntil`),
   `MfaFailedException` and `PasswordRejectedException` (`$violations`).
   Their constructors are protected, and so is the constructor of
   `AuthenticatorException`; a class extends at most a category and the
   base, the depth of two that `ArfaConformanceTest` allows in the package.
3. **Families.** `AuthenticationUnavailableException` (8424),
   `LoginProviderFailedException` (8805) and
   `BreachCheckUnavailableException` (8892) implement `Runtime`;
   `ForeignIdentityException` (8801) implements `Configuration`; the other
   authentication, login, lock and second-factor failures stay
   `Unauthenticated`, as ADR-014 planned.
4. **Removed.** The members 6.1.0 deprecated, and the factories of the old
   classes; the old classes that keep their names are now categories.
   | 6.1.0 | 7.0.0 |
   |---|---|
   | `new AuthenticationException(...)`, `fromReason()`, `expired()` | `AuthenticationException::forFailure()`, or the class of the reason |
   | `AuthenticationException::missingCredential()`, `invalidSignature()`, `invalidApiKey()` | `MissingCredentialException::detected()`, `InvalidSignatureException::detected()`, `InvalidApiKeyException::detected()` |
   | `AuthenticationException::replayDetected()`, `unsupportedAlgorithm()` | `ReplayDetectedException::forToken()`, `UnsupportedTokenAlgorithmException::named()` |
   | `ConfigurationException::noSigningKeys()`, `invalidSigningKey()`, `unsupportedAlgorithm()`, `emptyAlgorithmAllowlist()` | `NoSigningKeysException::forValidator()`, `InvalidSigningKeyException::empty()`, `UnsupportedSigningAlgorithmException::named()`, `EmptyAlgorithmAllowlistException::given()` |
   | `ConfigurationException::clockSkewOutOfRange()` | `InvalidClockSkewException::outOfRange($maximum)` |
   | `ConfigurationException::apiKeyHashNotSha256()`, `emptyApiKey()` | `InvalidApiKeyEntryException::hashNotSha256()`, `emptyKey()` |
   | `ConfigurationException::userEntryWithoutHash()`, `unprintableRealm()`, `providerNotRegistered()` | `InvalidUserEntryException::withoutHash()`, `InvalidRealmException::unprintable()`, `ProviderNotRegisteredException::named()` |
   | `ConfigurationException::policyOutsideRange()`, `policyBelowMinimum()` and the five other policy rules | `InvalidPolicyException::outsideRange()`, `belowMinimum()`, … |
   | `ConfigurationException::valueOutsideRange()`, `emptyValue()` and the eight other value rules | `InvalidValueException::outsideRange()`, `empty()`, … |
   | `ConfigurationException::secretTooShort()` and the five other signing key rules | `UnusableSigningKeyException::secretTooShort()`, … |
   | the seven configuration constructors that took a text | the named constructor of the rule |
   | `LoginFailedException::invalidCredentials()`, `providerRejected()`, `accountNotFound()`, `contextExpired()`, `providerFailed()` | `LoginDeniedException::invalidCredentials()`, `ForeignIdentityException::returnedBy()`, `AccountNotFoundException::forPrincipal()`, `LoginContextExpiredException::mustRestart()`, `LoginProviderFailedException::unavailable()` |
   | `AccountLockedException::temporarily()`, `permanently()` | `AccountTemporarilyLockedException::until()`, `AccountPermanentlyLockedException::untilUnlocked()` |
   | `MfaFailedException::invalidCode()`, `notEnrolled()` | `InvalidMfaCodeException::rejected()`, `MfaNotEnrolledException::forAccount()` |
   | `PasswordPolicyViolationException::breached()`, `breachCheckUnavailable()` | `BreachedPasswordException::found()`, `BreachCheckUnavailableException::checkerFailed()` |
   | `TokenRevokedException::REFRESH_REUSE`, `RateLimitExceededException::LOGIN` | `CODE` |
5. **Names of the domain.** `Integration\PsrAuditLogger` is
   `Integration\LoginAuditTrail`. The data of a configuration failure has
   the name of what it holds: `InvalidUserEntryException::$username`,
   `InvalidPolicyException::$claim` (a reserved claim), and
   `InvalidClockSkewException::$minimum` and `$maximum`, the bound given by
   `JwtValidationPolicy::MAX_CLOCK_SKEW`.
6. **Tests.** `ExceptionShapeTest` lists no deviation and samples instants,
   so `AccountTemporarilyLockedException::until()` is built too;
   `ArfaConformanceTest` lets an exception base be abstract when its
   constructor is protected; `ErrorCodeTest` and `LoginErrorCodeTest` check
   one class per code, the block and category of each, and the family of
   each.

## Consequences

- A `catch` of `AuthenticationException`, `ConfigurationException`,
  `LoginFailedException`, `AccountLockedException` or `MfaFailedException`
  keeps taking what it took in 6.x. A `catch` of
  `PasswordPolicyViolationException` takes only 8890 now: catch
  `PasswordRejectedException` for the three.
- An edge that encodes failures by category answers 8424, 8805 and 8892 as
  faults of the server, and 8801 as a fault of the configuration.
- A `kcode complexity` warning of 6.1.0 goes: no exception class has more
  than ten public methods.
- 41 public types more, 170 in all.

## Alternatives Considered

- **Interfaces as categories.** Rejected: `AuthenticationException`,
  `AccountLockedException` and `PasswordRejectedException` carry state and
  behaviour their classes share; an interface would repeat it in every
  class.
- **No categories.** Rejected: a handler would list up to 17 classes to
  catch what one `catch` takes now, and `$lockedUntil`, `$violations` and
  `clientMessage()` would have no common type.
- **Keep `PasswordPolicyViolationException` as the category.** Rejected:
  a breach check that could not answer is no violation of the policy; the
  category is named for what the three share, a password the component did
  not accept.

## ARFA 1.3

P5 (Continuous Observability): each failure has a class and a stable code,
and the family of each says who fixes it.
